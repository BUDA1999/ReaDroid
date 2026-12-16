"""Reconstrução e compilação de APK: apktool b + zipalign + assinatura, automatizado.

A ideia: você usa a opção de extração (Apktool) pra decodificar o APK, edita o
smali/recursos como quiser, e aqui a gente faz o resto - reconstrói, alinha,
assina e confere - pra sair um APK pronto pra instalar, sem decorar comandos.

Isso usa só ferramentas padrão do ecossistema Android (apktool, zipalign,
apksigner/jarsigner), chamadas sempre com lista de argumentos (sem shell).
Nenhum arquivo é enviado pra internet e o projeto original não é alterado.

Use só em APKs seus ou que você tem autorização para modificar. Reassinar um
app troca a identidade do desenvolvedor original: o resultado não substitui
nem atualiza o app da loja, e redistribuir o app de outra pessoa sem permissão
pode violar a licença dele.
"""
from __future__ import annotations

import os
import re
import shutil
import time
import uuid
import hashlib
from pathlib import Path
from typing import Any

from .analyzer import _run, sha256_file  # mesmo helper de subprocess já usado no projeto

DEFAULT_ALIAS = "readroid"
DEFAULT_STOREPASS = "readroid123"

# Pequenas edições que só fazem sentido numa pasta já decodificada pelo Apktool,
# porque é aí que o AndroidManifest.xml volta a ser texto editável.
QUICK_EDITS = {
    "debuggable_on": "Ativar android:debuggable",
    "debuggable_off": "Desativar android:debuggable",
    "allowbackup_off": "Desativar android:allowBackup",
    "cleartext_on": "Permitir tráfego HTTP (usesCleartextTraffic)",
    "add_internet": "Adicionar permissão de INTERNET",
}


def _manifest_path(decoded_dir: Path) -> Path:
    return decoded_dir / "AndroidManifest.xml"


def apply_quick_edits(decoded_dir: Path, edits: list[str]) -> dict[str, Any]:
    manifest = _manifest_path(decoded_dir)
    if not manifest.is_file():
        return {"ok": False, "message": "AndroidManifest.xml não encontrado. Rode a extração com Apktool primeiro."}
    text = manifest.read_text(encoding="utf-8", errors="replace")
    applied = []

    def set_app_attr(attr: str, value: str) -> None:
        nonlocal text
        pattern = re.compile(rf'android:{attr}="[^"]*"')
        if pattern.search(text):
            text = pattern.sub(f'android:{attr}="{value}"', text, count=1)
        else:
            text = re.sub(r"<application\b", f'<application android:{attr}="{value}"', text, count=1)

    if "debuggable_on" in edits:
        set_app_attr("debuggable", "true")
        applied.append("debuggable=true")
    if "debuggable_off" in edits:
        set_app_attr("debuggable", "false")
        applied.append("debuggable=false")
    if "allowbackup_off" in edits:
        set_app_attr("allowBackup", "false")
        applied.append("allowBackup=false")
    if "cleartext_on" in edits:
        set_app_attr("usesCleartextTraffic", "true")
        applied.append("usesCleartextTraffic=true")
    if "add_internet" in edits and "android.permission.INTERNET" not in text:
        text = re.sub(
            r"(<manifest\b[^>]*>)",
            r'\1\n    <uses-permission android:name="android.permission.INTERNET"/>',
            text, count=1,
        )
        applied.append("uses-permission INTERNET adicionada")
    manifest.write_text(text, encoding="utf-8")
    return {"ok": True, "applied": applied, "manifest": str(manifest)}


_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")


def valid_package_name(name: str) -> bool:
    """Formato do Android: segmentos separados por ponto, cada um começando com
    letra, pelo menos dois segmentos (com.exemplo, não só exemplo)."""
    return bool(_PACKAGE_RE.match(name))


def rename_package(decoded_dir: Path, new_package: str) -> dict[str, Any]:
    """Renomeia o applicationId (pacote) de um APK já decodificado pelo Apktool.

    Isso é 'melhor esforço': reescreve o manifesto, MOVE as pastas smali do
    pacote antigo para o novo (o código Android é organizado em pastas que
    espelham o nome do pacote) e troca as referências de classe dentro dos
    arquivos .smali, nas duas formas que aparecem (com ponto e com barra, tipo
    smali: "Lcom/exemplo/app/MainActivity;"). Reflection, nomes de pacote
    montados em runtime ou ofuscação pesada podem escapar da substituição -
    sempre teste o APK reconstruído antes de confiar nele.
    """
    manifest = _manifest_path(decoded_dir)
    if not manifest.is_file():
        return {"ok": False, "message": "AndroidManifest.xml não encontrado. Rode a extração com Apktool primeiro."}
    if not valid_package_name(new_package):
        return {"ok": False, "message": "Nome de pacote inválido. Use o formato com.exemplo.app "
                                        "(letras, números, '_' e pelo menos um ponto)."}

    text = manifest.read_text(encoding="utf-8", errors="replace")
    match = re.search(r'package="([^"]+)"', text)
    if not match:
        return {"ok": False, "message": "Não encontrei o atributo package= no AndroidManifest.xml."}
    old_package = match.group(1)
    if old_package == new_package:
        return {"ok": True, "old_package": old_package, "new_package": new_package,
                "directories_moved": 0, "files_updated": 0,
                "message": "O pacote já é esse; nada para renomear."}

    old_path, new_path = old_package.replace(".", "/"), new_package.replace(".", "/")

    # 1) manifesto: troca o atributo package=
    text = text.replace(f'package="{old_package}"', f'package="{new_package}"', 1)
    manifest.write_text(text, encoding="utf-8")

    # 2) move as pastas smali (pode haver várias com multidex: smali, smali_classes2...)
    directories_moved = 0
    for smali_root in sorted(decoded_dir.glob("smali*")):
        if not smali_root.is_dir():
            continue
        old_dir = smali_root / old_path
        if not old_dir.is_dir():
            continue
        new_dir = smali_root / new_path
        new_dir.parent.mkdir(parents=True, exist_ok=True)
        if new_dir.exists():
            # a pasta de destino já existe (outro smali_classesN criou antes) - mescla o conteúdo
            for item in old_dir.iterdir():
                shutil.move(str(item), str(new_dir / item.name))
            old_dir.rmdir()
        else:
            shutil.move(str(old_dir), str(new_dir))
        directories_moved += 1
        # limpa as pastas do caminho antigo que ficaram vazias
        parent = old_dir.parent
        while parent != smali_root and parent.is_dir() and not any(parent.iterdir()):
            empty, parent = parent, parent.parent
            empty.rmdir()

    # 3) troca as referências ao pacote dentro do código (forma com ponto e forma smali/com barra)
    # Lookahead só proíbe outra LETRA/NÚMERO logo depois (pra não confundir "com.x.app"
    # com "com.x.app2"); um ponto depois é permitido de propósito, porque é assim que o
    # pacote aparece como prefixo de uma classe totalmente qualificada
    # (ex.: android:name="com.x.app.MainActivity" deve virar "com.novo.pacote.MainActivity").
    dotted_re = re.compile(r"(?<![\w.])" + re.escape(old_package) + r"(?!\w)")
    slashed_re = re.compile(re.escape("L" + old_path + "/"))
    files_updated = 0
    for smali_file in decoded_dir.rglob("*.smali"):
        try:
            content = smali_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        updated = slashed_re.sub("L" + new_path + "/", content)
        updated = dotted_re.sub(new_package, updated)
        if updated != content:
            smali_file.write_text(updated, encoding="utf-8")
            files_updated += 1

    # o manifesto pode citar o pacote de novo em outros atributos (android:name relativo etc.)
    manifest_text = manifest.read_text(encoding="utf-8", errors="replace")
    updated_manifest = dotted_re.sub(new_package, manifest_text)
    if updated_manifest != manifest_text:
        manifest.write_text(updated_manifest, encoding="utf-8")

    return {"ok": True, "old_package": old_package, "new_package": new_package,
            "directories_moved": directories_moved, "files_updated": files_updated,
            "message": f"Pacote renomeado de {old_package} para {new_package}.",
            "warning": "Melhor esforço: reflection, strings de pacote montadas em runtime ou "
                       "ofuscação pesada podem não ser cobertas. Teste o APK antes de confiar nele."}


def ensure_keystore(keystore_path: Path, alias: str = DEFAULT_ALIAS,
                    storepass: str = DEFAULT_STOREPASS, keypass: str | None = None) -> dict[str, Any]:
    """Cria uma keystore local se ainda não existir. Nunca sobrescreve uma existente."""
    if keystore_path.is_file():
        return {"ok": True, "created": False, "path": str(keystore_path), "alias": alias}
    keytool = shutil.which("keytool")
    if not keytool:
        return {"ok": False, "created": False,
                "message": "keytool não encontrado. Instale: pkg install openjdk-21"}
    keystore_path.parent.mkdir(parents=True, exist_ok=True)
    dname = "CN=ReaDroid, OU=OffensiveTec, O=OffensiveTec, L=Local, ST=Local, C=BR"
    cmd = [keytool, "-genkeypair", "-keystore", str(keystore_path), "-alias", alias,
           "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
           "-storepass", storepass, "-keypass", keypass or storepass, "-dname", dname]
    result = _run(cmd, timeout=60)
    ok = result["returncode"] == 0 and keystore_path.is_file()
    return {"ok": ok, "created": ok, "path": str(keystore_path), "alias": alias,
            "stderr": result["stderr"] if not ok else ""}


def find_invalid_resource_names(decoded_dir: Path) -> list[str]:
    """List dollar-prefixed file resources rejected by AAPT2 (not values XML).

    Diagnostic only; resource renaming can break XML/Smali/public.xml references.
    """
    res_dir = decoded_dir / "res"
    if not res_dir.is_dir():
        return []
    invalid = []
    for path in sorted(res_dir.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(res_dir)
        if len(relative.parts) != 2 or relative.parts[0].startswith("values"):
            continue
        if path.name.startswith("$"):
            invalid.append(str(path))
    return invalid


_RESOURCE_NAME_RE = re.compile(r"^[a-z0-9_]+$")
_TEXT_XML_REFERENCE_EXTENSIONS = {".xml"}


def _resource_type(folder_name: str) -> str:
    """Return the Android resource type, ignoring qualifiers such as -hdpi."""
    return folder_name.split("-", 1)[0]


def _resource_entry_name(path: Path) -> str:
    name = path.stem
    # Android nine-patch files are named *.9.png but their entry omits .9.
    if path.name.lower().endswith(".9.png") and name.endswith(".9"):
        name = name[:-2]
    return name


def _tree_signature(root: Path) -> tuple[tuple[str, str], ...]:
    """Hash every regular file and record directories; reject links/special files."""
    entries: list[tuple[str, str]] = []
    for path in sorted(root.rglob("*"), key=lambda item: item.as_posix()):
        if path.is_symlink():
            raise OSError(f"Link simbólico não permitido na pasta: {path.relative_to(root)}")
        rel = path.relative_to(root).as_posix()
        if path.is_dir():
            entries.append(("D:" + rel, ""))
        elif path.is_file():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            entries.append(("F:" + rel, digest))
        else:
            raise OSError(f"Tipo de ficheiro não suportado: {rel}")
    return tuple(entries)


def _xml_candidate_changes(data: bytes, old_names: dict[tuple[str, str], str], path: Path) -> tuple[bytes, int]:
    """Rewrite only parsed XML resource tokens and typed resource declarations.

    This deliberately is not a global byte/string replacement: references must be
    syntactically typed Android references, or a name attribute on a declaration
    whose resource type matches the renamed file.
    """
    import xml.etree.ElementTree as ET

    text = data.decode("utf-8-sig")
    try:
        ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"XML não analisável ({path}): {exc}") from exc

    count = 0
    # Keep comments byte-for-byte; Android XML references are rewritten only in
    # parsed XML content outside comments, never in prose or comment examples.
    comment_re = re.compile(r"<!--.*?-->", re.DOTALL)
    pieces = comment_re.split(text)
    comments = comment_re.findall(text)

    def update_xml_segment(segment: str) -> str:
        nonlocal count
        for (res_type, old), new in sorted(old_names.items()):
            ref = re.compile(
                r"(?<![A-Za-z0-9_])(@(?:\*?[A-Za-z0-9_.]+:)?" + re.escape(res_type)
                + r"/)" + re.escape(old) + r"(?![A-Za-z0-9_])"
            )
            segment, found = ref.subn(lambda match: match.group(1) + new, segment)
            count += found

        # public.xml, <item type="...">, and typed <drawable name="...">
        # declarations: only replace the name attribute on the matching element.
        tag_re = re.compile(r"<(public|item|[A-Za-z_][\w.-]*)\b[^>]*>", re.DOTALL)
        attr_type_re = re.compile(r"\btype\s*=\s*([\"'])([^\"']+)\1")
        attr_name_re = re.compile(r"\bname\s*=\s*([\"'])([^\"']+)\1")

        def update_tag(tag_match: re.Match[str]) -> str:
            nonlocal count
            tag = tag_match.group(0)
            tag_name = tag_match.group(1)
            type_match = attr_type_re.search(tag)
            name_match = attr_name_re.search(tag)
            for (res_type, old), new in old_names.items():
                declared_type = type_match.group(2) if type_match else tag_name
                if declared_type == res_type and name_match and name_match.group(2) == old:
                    start, end = name_match.span(2)
                    tag = tag[:start] + new + tag[end:]
                    count += 1
                    break
            return tag

        return tag_re.sub(update_tag, segment)

    rewritten: list[str] = []
    for index, piece in enumerate(pieces):
        rewritten.append(update_xml_segment(piece))
        if index < len(comments):
            rewritten.append(comments[index])
    updated = "".join(rewritten).encode("utf-8")
    # Preserve a UTF-8 BOM if the original had one.
    if data.startswith(b"\xef\xbb\xbf"):
        updated = b"\xef\xbb\xbf" + updated
    return updated, count


def plan_dollar_resource_repair(decoded_dir: Path) -> dict[str, Any]:
    """Build a non-mutating proposal for invalid '$'-prefixed file resources.

    Only exact XML resource references and typed declarations are candidates for
    rewriting. Known non-XML references block the plan for manual review.
    """
    root = Path(decoded_dir)
    if root.is_symlink() or not root.is_dir():
        return {"ok": False, "message": "Pasta decodificada inválida ou simbólica; nada foi alterado.",
                "renames": [], "updates": [], "conflicts": [], "warnings": []}
    try:
        root = root.resolve(strict=True)
        res_dir = root / "res"
        if res_dir.is_symlink() or not res_dir.is_dir():
            return {"ok": False, "message": "Pasta res/ não encontrada ou não é segura.",
                    "renames": [], "updates": [], "conflicts": [], "warnings": []}
        _tree_signature(root)
    except OSError as exc:
        return {"ok": False, "message": f"Não foi possível validar a pasta: {exc}",
                "renames": [], "updates": [], "conflicts": [], "warnings": []}

    invalid = [Path(item) for item in find_invalid_resource_names(root)]
    if not invalid:
        return {"ok": False, "message": "Não encontrei ficheiros de recursos iniciados por '$'.",
                "renames": [], "updates": [], "conflicts": [], "warnings": []}

    conflicts: list[str] = []
    warnings = ["Referências binárias ou construídas dinamicamente podem não ser encontradas; teste o APK reconstruído."]
    rename_records: list[dict[str, str]] = []
    names: dict[tuple[str, str], str] = {}
    targets: set[Path] = set()
    for source in invalid:
        if not source.is_file() or source.is_symlink() or not source.resolve().is_relative_to(root):
            conflicts.append(f"Caminho de recurso fora da pasta ou não regular: {source}")
            continue
        res_type = _resource_type(source.parent.name)
        old = _resource_entry_name(source)
        new = old[1:]
        target = source.with_name(source.name[1:])
        if not new or not _RESOURCE_NAME_RE.fullmatch(new):
            conflicts.append(f"Nome de destino incompatível com AAPT2: {source.relative_to(root)} → {target.name}")
            continue
        if target in targets:
            conflicts.append(f"Dois recursos apontariam para o mesmo ficheiro: {target.relative_to(root)}")
        targets.add(target)
        names[(res_type, old)] = new
        rename_records.append({"source": source.relative_to(root).as_posix(),
                               "target": target.relative_to(root).as_posix(),
                               "type": res_type, "old_name": old, "new_name": new})

    # Index the full Android resource namespace, not merely the source directory.
    occupied: dict[str, set[str]] = {}
    for path in res_dir.rglob("*"):
        if path.is_symlink():
            conflicts.append(f"Link simbólico dentro de res/: {path.relative_to(root)}")
            continue
        if path.is_file():
            folder = path.parent.name
            if folder.startswith("values"):
                continue
            res_type = _resource_type(folder)
            occupied.setdefault(res_type, set()).add(_resource_entry_name(path))

    xml_files = sorted(root.rglob("*.xml"))
    parsed_roots: dict[Path, Any] = {}
    import xml.etree.ElementTree as ET
    for xml_path in xml_files:
        if xml_path.is_symlink() or not xml_path.resolve().is_relative_to(root):
            conflicts.append(f"XML simbólico ou fora da pasta: {xml_path}")
            continue
        try:
            parsed_roots[xml_path] = ET.fromstring(xml_path.read_bytes())
        except (OSError, ET.ParseError) as exc:
            raw = b""
            try:
                raw = xml_path.read_bytes()
            except OSError:
                pass
            if any(old.encode("utf-8") in raw for _, old in names):
                conflicts.append(f"XML com referência potencial não analisável: {xml_path.relative_to(root)} ({exc})")

    # Values and public declarations occupy names across every configuration.
    for xml_path, xml_root in parsed_roots.items():
        if not xml_path.is_relative_to(res_dir):
            continue
        folder = xml_path.parent.name
        for element in xml_root.iter():
            tag = element.tag.rsplit("}", 1)[-1]
            res_type = element.attrib.get("type") if tag in {"item", "public"} else tag
            name = element.attrib.get("name")
            if res_type and name:
                occupied.setdefault(res_type, set()).add(name)

    source_keys = {(record["type"], record["old_name"]) for record in rename_records}
    for record in rename_records:
        target = root / record["target"]
        if target.exists() and target not in invalid:
            conflicts.append(f"O caminho de destino já existe: {record['target']}")
        res_type, new = record["type"], record["new_name"]
        # Any existing variant or values/public declaration with this name is a
        # namespace conflict, including resources in a different qualifier.
        if new in occupied.get(res_type, set()) and (res_type, new) not in source_keys:
            conflicts.append(f"Colisão no espaço de nomes {res_type}: {new} já existe noutro recurso/configuração")

    updates: list[dict[str, Any]] = []
    known_non_xml: list[str] = []
    replacements = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink() or path.suffix.lower() == ".xml":
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            conflicts.append(f"Não foi possível ler {path.relative_to(root)}: {exc}")
            continue
        if any(old.encode("utf-8") in data for _, old in names):
            known_non_xml.append(path.relative_to(root).as_posix())
    if known_non_xml:
        conflicts.extend("Referência fora do XML suportado requer revisão manual: " + item for item in known_non_xml)

    for xml_path in xml_files:
        if xml_path not in parsed_roots or xml_path.is_symlink():
            continue
        try:
            before = xml_path.read_bytes()
            after, count = _xml_candidate_changes(before, names, xml_path)
        except (OSError, UnicodeError, ValueError) as exc:
            conflicts.append(str(exc))
            continue
        if after != before:
            replacements += count
            updates.append({"path": xml_path.relative_to(root).as_posix(),
                            "references": count, "_before": before, "_after": after})

    if not rename_records:
        conflicts.append("Não foi possível preparar renomeações seguras.")
    return {"ok": not conflicts, "message": "Proposta apenas; nenhuma alteração aplicada.",
            "renames": rename_records, "updates": updates, "reference_count": replacements,
            "conflicts": conflicts, "warnings": warnings}


def apply_dollar_resource_repair(decoded_dir: Path, plan: dict[str, Any], confirmed: bool = False) -> dict[str, Any]:
    """Apply a reviewed proposal only after explicit confirmation and verified backup."""
    if not confirmed:
        return {"ok": False, "message": "É necessária confirmação explícita; nada foi alterado."}
    if not plan.get("ok"):
        return {"ok": False, "message": "A proposta tem conflitos; nada foi alterado."}
    root = Path(decoded_dir).resolve(strict=True)
    fresh = plan_dollar_resource_repair(root)
    if not fresh.get("ok"):
        return {"ok": False, "message": "A verificação atual encontrou conflitos; nada foi alterado.",
                "conflicts": fresh.get("conflicts", [])}
    # Refuse stale plans rather than applying paths/references that changed since review.
    if fresh["renames"] != plan.get("renames") or fresh.get("reference_count") != plan.get("reference_count"):
        return {"ok": False, "message": "A pasta mudou desde a revisão; gere uma nova proposta.",
                "conflicts": []}

    backup = root.with_name(root.name + f".readroid-backup-{time.time_ns()}")
    touched: list[Path] = []
    temps: list[Path] = []
    try:
        before_signature = _tree_signature(root)
        shutil.copytree(root, backup)
        if _tree_signature(backup) != before_signature:
            raise OSError("A verificação de integridade do backup falhou.")
    except Exception as exc:
        if backup.exists():
            shutil.rmtree(backup, ignore_errors=True)
        return {"ok": False, "message": f"Backup não verificado; nada foi alterado: {exc}", "backup": None}

    try:
        # Stage all updated XML next to the original, then replace each atomically.
        for update in fresh["updates"]:
            path = root / update["path"]
            if path.read_bytes() != update["_before"]:
                raise OSError(f"O ficheiro mudou durante a operação: {update['path']}")
            temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.readroid-tmp")
            temps.append(temp)
            temp.write_bytes(update["_after"])
            os.chmod(temp, path.stat().st_mode)
            temp.replace(path)
            touched.append(path)
        for record in fresh["renames"]:
            source, target = root / record["source"], root / record["target"]
            if target.exists() or not source.is_file():
                raise OSError(f"Conflito durante a renomeação: {record['source']}")
            source.rename(target)
            touched.append(target)
    except Exception as exc:
        rollback_errors: list[str] = []
        # Restore moved resource files from the verified snapshot, and restore XML.
        for record in reversed(fresh["renames"]):
            source, target = root / record["source"], root / record["target"]
            if target.exists() and not source.exists():
                try:
                    target.rename(source)
                except OSError as rollback_exc:
                    rollback_errors.append(f"{record['source']}: {rollback_exc}")
        for update in fresh["updates"]:
            path = root / update["path"]
            if path.exists() and path.read_bytes() != update["_before"]:
                try:
                    shutil.copy2(backup / update["path"], path)
                except OSError as rollback_exc:
                    rollback_errors.append(f"{update['path']}: {rollback_exc}")
        for temp in temps:
            temp.unlink(missing_ok=True)
        message = f"Falha ao aplicar; foi tentada a reversão pelo backup: {exc}"
        if rollback_errors:
            message += " | ERRO de reversão: " + "; ".join(rollback_errors)
        return {"ok": False, "message": message, "backup": str(backup),
                "rollback_errors": rollback_errors}

    return {"ok": True, "message": "Correção aplicada após confirmação; backup verificado e mantido.",
            "backup": str(backup), "renamed": len(fresh["renames"]),
            "references_updated": fresh.get("reference_count", 0),
            "warnings": fresh.get("warnings", [])}


def rebuild_apk(decoded_dir: Path, output_apk: Path) -> dict[str, Any]:
    """apktool b: reconstrói o APK a partir da pasta decodificada (smali + recursos)."""
    apktool = shutil.which("apktool")
    if not apktool:
        return {"ok": False, "message": "Apktool não encontrado. Instale: pkg install apktool"}
    if not decoded_dir.is_dir():
        return {"ok": False, "message": f"Pasta não encontrada: {decoded_dir}"}
    invalid_resources = find_invalid_resource_names(decoded_dir)
    if invalid_resources:
        preview = "\n".join(f"  - {path}" for path in invalid_resources[:20])
        if len(invalid_resources) > 20:
            preview += f"\n  - … e mais {len(invalid_resources) - 20} arquivo(s)"
        return {"ok": False, "returncode": None, "stdout": "", "stderr": "",
                "invalid_resources": invalid_resources,
                "message": ("Nomes de recursos Android inválidos para AAPT2; a reconstrução foi "
                            "interrompida antes de alterar a pasta.\n" + preview + "\n"
                            "Os nomes iniciados por '$' precisam de uma correção compatível com "
                            "as referências ao recurso nos XML/Smali/public.xml. Faça cópia antes; "
                            "o ReaDroid não renomeia automaticamente para não quebrar referências.")}
    output_apk.parent.mkdir(parents=True, exist_ok=True)
    # Build aside; only replace the destination after Apktool succeeded and
    # produced a file, so failures cannot leave a partial APK or destroy an old one.
    temporary_apk = output_apk.with_name(f".{output_apk.name}.{uuid.uuid4().hex}.tmp.apk")
    result = _run([apktool, "b", str(decoded_dir), "-o", str(temporary_apk)], timeout=600)
    ok = result["returncode"] == 0 and temporary_apk.is_file()
    if ok:
        temporary_apk.replace(output_apk)
    else:
        temporary_apk.unlink(missing_ok=True)
    return {"ok": ok, "returncode": result["returncode"], "stdout": result["stdout"][-4000:],
            "stderr": result["stderr"][-4000:], "output": str(output_apk)}


def align_apk(in_apk: Path, out_apk: Path) -> dict[str, Any]:
    """zipalign: otimiza o alinhamento dos dados do ZIP. Vem junto do pacote 'aapt' no Termux."""
    zipalign = shutil.which("zipalign")
    if not zipalign:
        return {"ok": False, "skipped": True,
                "message": "zipalign não encontrado (pkg install aapt). Seguindo sem alinhar - "
                           "o APK ainda deve instalar normalmente fora da Play Store."}
    result = _run([zipalign, "-f", "-p", "4", str(in_apk), str(out_apk)], timeout=180)
    ok = result["returncode"] == 0 and out_apk.is_file()
    return {"ok": ok, "skipped": False, "returncode": result["returncode"], "stderr": result["stderr"][-2000:]}


def sign_apk(apk: Path, keystore: Path, alias: str = DEFAULT_ALIAS,
            storepass: str = DEFAULT_STOREPASS, keypass: str | None = None) -> dict[str, Any]:
    """Assina com apksigner (v1+v2+v3, preferido) ou jarsigner (só v1) como alternativa."""
    apksigner = shutil.which("apksigner")
    if apksigner:
        cmd = [apksigner, "sign", "--ks", str(keystore), "--ks-key-alias", alias,
               "--ks-pass", f"pass:{storepass}", "--key-pass", f"pass:{keypass or storepass}", str(apk)]
        result = _run(cmd, timeout=180)
        ok = result["returncode"] == 0
        return {"ok": ok, "tool": "apksigner", "scheme": "v1 + v2 + v3", "returncode": result["returncode"],
                "stderr": result["stderr"][-2000:]}
    jarsigner = shutil.which("jarsigner")
    if jarsigner:
        cmd = [jarsigner, "-sigalg", "SHA256withRSA", "-digestalg", "SHA-256", "-keystore", str(keystore),
               "-storepass", storepass, "-keypass", keypass or storepass, str(apk), alias]
        result = _run(cmd, timeout=180)
        ok = result["returncode"] == 0
        return {"ok": ok, "tool": "jarsigner", "scheme": "v1 apenas", "returncode": result["returncode"],
                "stderr": result["stderr"][-2000:],
                "warning": "Sem apksigner, só a assinatura v1 (JAR) foi aplicada. Apps com "
                           "targetSdkVersion 24+ podem ser recusados pelo instalador do Android 7+. "
                           "Para assinatura completa: pkg install apksigner"}
    return {"ok": False, "message": "Nem apksigner nem jarsigner encontrados. Instale: "
                                    "pkg install apksigner  (ou openjdk-21 para o jarsigner)."}


def verify_apk(apk: Path) -> dict[str, Any]:
    apksigner = shutil.which("apksigner")
    if not apksigner:
        return {"ok": None, "message": "apksigner não encontrado; verificação automática pulada."}
    result = _run([apksigner, "verify", "--verbose", str(apk)], timeout=60)
    return {"ok": result["returncode"] == 0, "stdout": result["stdout"][-3000:], "stderr": result["stderr"][-2000:]}


def build_pipeline(decoded_dir: Path, work_dir: Path, keystore: Path, alias: str = DEFAULT_ALIAS,
                   storepass: str = DEFAULT_STOREPASS, quick_edits: list[str] | None = None,
                   progress=None) -> dict[str, Any]:
    """Roda tudo em sequência: edições rápidas (opcional) -> build -> align -> keystore -> sign -> verify."""
    say = progress or (lambda m: None)
    steps: dict[str, Any] = {}
    work_dir.mkdir(parents=True, exist_ok=True)

    if quick_edits:
        say("aplicando edições rápidas no manifesto")
        steps["quick_edits"] = apply_quick_edits(decoded_dir, quick_edits)

    say("reconstruindo o APK (apktool b)")
    unsigned = work_dir / "unsigned.apk"
    steps["rebuild"] = rebuild_apk(decoded_dir, unsigned)
    if not steps["rebuild"]["ok"]:
        return {"ok": False, "steps": steps, "final_apk": None}

    say("alinhando (zipalign)")
    aligned = work_dir / "aligned.apk"
    steps["align"] = align_apk(unsigned, aligned)
    to_sign = aligned if steps["align"].get("ok") else unsigned

    say("preparando a chave de assinatura")
    steps["keystore"] = ensure_keystore(keystore, alias, storepass)
    if not steps["keystore"]["ok"]:
        return {"ok": False, "steps": steps, "final_apk": None}

    say("assinando o APK")
    steps["sign"] = sign_apk(to_sign, keystore, alias, storepass)
    if not steps["sign"]["ok"]:
        return {"ok": False, "steps": steps, "final_apk": None}

    say("verificando a assinatura")
    steps["verify"] = verify_apk(to_sign)
    if steps["verify"]["ok"] is False:
        # ok=None significa "apksigner não instalado" (verificação pulada), não falha.
        # Já False é um APK que o apksigner explicitamente reprovou: não pode sair
        # do pipeline como "pronto para instalar".
        steps["verify"]["message"] = "A assinatura não foi validada; não instale este APK."
        return {"ok": False, "steps": steps, "final_apk": None}
    steps["sha256"] = sha256_file(to_sign)
    return {"ok": True, "steps": steps, "final_apk": str(to_sign)}
