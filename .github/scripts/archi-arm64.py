#!/usr/bin/env python3
"""Build preparation and verification for Archi 5.12.1 Windows ARM64.

The product is compiled from the upstream release commit in a separate
checkout. No official prebuilt Archi distribution is used.
"""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "source"
RELEASE = "2e3c4235acce74aeeedba8026b7c721d16b0cf84"
VERSION = "5.12.1"
ARM64 = 0xAA64
PRODUCTS = SOURCE / "com.archimatetool.editor.product/target/products"
ARTIFACT = ROOT / "arm64-artifact" / f"Archi-{VERSION}-windows-arm64-with-jre.zip"


def prepare():
    head = subprocess.check_output(
        ["git", "-C", str(SOURCE), "rev-parse", "HEAD"], text=True
    ).strip()
    if head != RELEASE:
        raise RuntimeError(f"Unexpected source revision: {head}")
    pom = SOURCE / "pom.xml"
    original = pom.read_text(encoding="utf-8")
    if "<revision>5.12.1-SNAPSHOT</revision>" not in original:
        raise RuntimeError("Unexpected upstream version")
    replacement = """<environments>
                        <environment>
                            <os>win32</os>
                            <ws>win32</ws>
                            <arch>aarch64</arch>
                        </environment>
                    </environments>"""
    patched, count = re.subn(r"<environments>[\s\S]*?</environments>", replacement, original)
    if count != 1:
        raise RuntimeError(f"Expected one environment block, got {count}")
    ET.fromstring(patched)
    pom.write_text(patched, encoding="utf-8", newline="\n")
    print(f"Archi {VERSION}, {head}: target win32/win32/aarch64", flush=True)


def machine(data):
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    offset = struct.unpack_from("<I", data, 60)[0]
    if offset + 6 > len(data) or data[offset:offset+4] != b"PE\0\0":
        return None
    return struct.unpack_from("<H", data, offset + 4)[0]


def check_pe(data, name):
    arch = machine(data)
    if arch != ARM64:
        raise RuntimeError(f"Expected ARM64 PE 0xAA64, got {arch!r}: {name}")
    print(f"PE ARM64: {name}", flush=True)


def product_root(directory):
    launchers = [p for p in directory.rglob("*")
                 if p.is_file() and p.name.lower() == "archi.exe"]
    if len(launchers) != 1:
        raise RuntimeError(f"Expected one Archi.exe, found {len(launchers)}")
    return launchers[0].parent


def check_product(product):
    exe = product / "Archi.exe"
    check_pe(exe.read_bytes(), str(exe))
    plugins = product / "plugins"
    swt_count = 0
    equinox_count = 0
    for entry in plugins.iterdir():
        name = entry.name
        if not (name.startswith("org.eclipse.swt.win32.win32.") or
                name.startswith("org.eclipse.equinox.launcher.win32.win32.")):
            continue
        if ".aarch64_" not in name:
            raise RuntimeError(f"Unexpected non-ARM64 platform fragment: {name}")
        is_swt = name.startswith("org.eclipse.swt.")
        native_count = 0
        if entry.is_dir():
            for dll in entry.rglob("*.dll"):
                check_pe(dll.read_bytes(), str(dll))
                native_count += 1
        elif entry.suffix == ".jar":
            with zipfile.ZipFile(entry) as jar:
                for member in jar.namelist():
                    if member.lower().endswith(".dll"):
                        check_pe(jar.read(member), name + "!" + member)
                        native_count += 1
        if is_swt:
            swt_count += native_count
        else:
            equinox_count += native_count
    if not swt_count or not equinox_count:
        raise RuntimeError("Missing native SWT or Equinox DLL")
    print(f"Verified Archi.exe, {swt_count} SWT DLLs, {equinox_count} Equinox DLLs.")


def isolated_env():
    env = os.environ.copy()
    for key in list(env):
        if key.upper() in ("JAVA_HOME", "JRE_HOME", "JDK_HOME", "CLASSPATH",
                           "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"):
            del env[key]
    root = Path(os.environ["SystemRoot"])
    env["PATH"] = str(root / "System32") + os.pathsep + str(root)
    return env


def run_logged(args, cwd, env, timeout):
    result = subprocess.run(
        [str(x) for x in args], cwd=str(cwd), env=env, timeout=timeout,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        errors="replace",
    )
    print(result.stdout, flush=True)
    result.check_returncode()
    return result.stdout


def check_runtime(runtime, cwd):
    for binary in ("bin/java.exe", "bin/javaw.exe", "bin/server/jvm.dll"):
        check_pe((runtime / binary).read_bytes(), "jre/" + binary)
    info = run_logged(
        [runtime / "bin/java.exe", "-XshowSettings:properties", "-version"],
        cwd, isolated_env(), 60,
    )
    if not re.search(r"(?m)^\s*os\.arch\s*=\s*aarch64\s*$", info):
        raise RuntimeError("Private Java did not report aarch64")
    if not re.search(r"(?m)^\s*java\.version\s*=\s*21(?:\.|\s*$)", info):
        raise RuntimeError("Private Java did not report Java 21")
    match = re.search(r"(?m)^\s*java\.home\s*=\s*(.+)$", info)
    if not match or Path(match.group(1).strip()).resolve() != runtime.resolve():
        raise RuntimeError("java.home does not identify the bundled runtime")
    print("Bundled native Java 21 started without system Java on PATH.")


def bundle_java(product):
    java_home = Path(os.environ["JAVA_HOME"])
    runtime = product / "jre"
    if runtime.exists():
        raise RuntimeError("Unexpected pre-existing runtime")
    if not (java_home / "jmods/java.base.jmod").is_file():
        raise RuntimeError("JDK does not contain jmods")
    subprocess.run(
        [str(java_home / "bin/jlink.exe"),
         "--module-path", str(java_home / "jmods"),
         "--add-modules", "ALL-MODULE-PATH",
         "--no-header-files", "--no-man-pages", "--output", str(runtime)],
        check=True,
    )
    for file in java_home.iterdir():
        if file.is_file() and file.name.upper().startswith(
            ("LICENSE", "NOTICE", "THIRD_PARTY_README", "COPYRIGHT", "ASSEMBLY_EXCEPTION")
        ) and not (runtime / file.name).exists():
            shutil.copy2(file, runtime / file.name)
    if not (runtime / "legal").is_dir():
        raise RuntimeError("Missing Java module legal notices")
    # Equinox searches a sibling jre before the system PATH when -vm is
    # absent. Remove any generated -vm override, never JVM arguments.
    ini = product / "Archi.ini"
    args = ini.read_text(encoding="utf-8-sig").splitlines()
    result = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.strip() == "-vmargs":
            result.extend(args[i:])
            break
        if arg.strip() == "-vm":
            if i+1 >= len(args) or args[i+1].startswith("-"):
                raise RuntimeError("Invalid -vm in Archi.ini")
            i += 2
            continue
        result.append(arg)
        i += 1
    if "-vmargs" not in result:
        raise RuntimeError("Missing -vmargs")
    ini.write_text("\n".join(result) + "\n", encoding="utf-8", newline="\n")
    if not any((product / x).is_file() for x in ("License.txt", "LICENSE.txt", "license.txt")):
        shutil.copy2(SOURCE / "License.txt", product / "License.txt")


def smoke_test(product, scratch):
    """Use the actual native launcher, not a direct Java invocation.

    The Archi command-line application initializes SWT and runs its normal
    model creation, loading and saving providers without opening the GUI.
    """
    scratch.mkdir()
    first = scratch / "created.archimate"
    second = scratch / "reopened.archimate"
    launcher = product / "Archi.exe"
    base = [launcher, "-application", "com.archimatetool.commandline.app",
            "-consoleLog", "-nosplash", "--launcher.suppressErrors",
            "-data", str(scratch / "workspace"), "--abortOnException"]
    # Run outside the installation directory to check the relocatable JRE.
    run_logged(base + ["--createEmptyModel", "--saveModel", first],
               scratch, isolated_env(), 180)
    if not first.is_file() or first.stat().st_size == 0:
        raise RuntimeError("ACLI did not produce the first model")
    run_logged(base + ["--loadModel", first, "--saveModel", second],
               scratch, isolated_env(), 180)
    if not second.is_file() or second.stat().st_size == 0:
        raise RuntimeError("ACLI did not reopen and save the model")
    print("ACLI smoke test passed: created, saved, reloaded and saved an ArchiMate model using the native launcher.")


def package():
    if not PRODUCTS.is_dir():
        raise RuntimeError(f"Missing Tycho products directory: {PRODUCTS}")
    candidates = []
    for path in PRODUCTS.rglob("*.zip"):
        with zipfile.ZipFile(path) as archive:
            if any(name.rsplit("/", 1)[-1].lower() == "archi.exe" for name in archive.namelist()):
                candidates.append(path)
    if len(candidates) != 1:
        raise RuntimeError(f"Expected one Windows product ZIP, found {candidates}")
    ARTIFACT.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="archi-arm64-") as directory:
        temp = Path(directory)
        unpacked = temp / "product"
        unpacked.mkdir()
        with zipfile.ZipFile(candidates[0]) as src:
            src.extractall(unpacked)
        product = product_root(unpacked)
        check_product(product)
        bundle_java(product)
        check_runtime(product / "jre", temp)
        # Preserve the product from the source build; only its launch INI
        # and private Java image were changed. Keep a single top-level folder.
        with zipfile.ZipFile(ARTIFACT, "w", compression=zipfile.ZIP_DEFLATED,
                             compresslevel=6, allowZip64=True) as dst:
            for file in sorted(product.rglob("*")):
                if file.is_file():
                    dst.write(file, "Archi/" + file.relative_to(product).as_posix())
        with zipfile.ZipFile(candidates[0]) as original, zipfile.ZipFile(ARTIFACT) as final:
            prefix = product.relative_to(unpacked).as_posix()
            prefix = "" if prefix == "." else prefix + "/"
            for entry in original.infolist():
                if entry.is_dir() or not entry.filename.startswith(prefix):
                    continue
                relative = entry.filename[len(prefix):]
                if relative.lower() == "archi.ini":
                    continue
                bundled = final.getinfo("Archi/" + relative)
                if (entry.CRC, entry.file_size) != (bundled.CRC, bundled.file_size):
                    raise RuntimeError(f"Product entry changed: {relative}")
            # Extract the exact deliverable for the runtime and ACLI tests.
            delivered = temp / "deliverable"
            final.extractall(delivered)
        final_product = product_root(delivered)
        check_product(final_product)
        check_runtime(final_product / "jre", temp)
        smoke_test(final_product, temp / "smoke")
    print(f"Verified self-contained archive: {ARTIFACT.name}, {ARTIFACT.stat().st_size} bytes")
    print("Interactive GUI, third-party extensions and exhaustive functional tests are not covered.")


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("prepare", "package"):
        raise SystemExit("Usage: archi-arm64.py prepare|package")
    (prepare if sys.argv[1] == "prepare" else package)()
