#!/usr/bin/env python3
"""
Analyze libflutter.so with PyGhidra and generate SSL pinning bypass scripts.

The script identifies certificate-verification candidates by following cross-
references from the "ssl_client" string, then emits one Frida JavaScript file
and one Renef Lua file containing the discovered RVAs.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import platform
import re
import shutil
import sys
import tempfile
import threading
import time
import traceback
import warnings
from dataclasses import dataclass, asdict
from importlib import metadata
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple


def _safe_str(value: object) -> str:
    # Ghidra objects can throw while converting to strings.
    # Keep their metadata useful and never let one bad object abort analysis.
    try:
        return str(value)
    except Exception:
        return "<unprintable>"


def _to_hex_offset(program, address) -> Optional[str]:
    # Convert an absolute Ghidra address into an RVA relative to the image base.
    image_base = program.getImageBase()
    if image_base is None or address is None:
        return None
    try:
        return hex(int(address.subtract(image_base)))
    except Exception:
        return None


@dataclass
class FunctionRecord:
    """Compact function metadata used for candidate selection and output."""

    name: str
    entry: str
    rva: Optional[str]
    parameter_count: int
    signature: str


def _iter_defined_strings(listing) -> Iterable:
    """Yield defined Ghidra data records that contain string values."""
    # Ghidra exposes only iterators for this API, so walk them in a loop.
    data_iter = listing.getDefinedData(True)
    while data_iter.hasNext():
        data = data_iter.next()
        try:
            # Skip malformed or unsupported data records.
            if data.hasStringValue():
                yield data
        except Exception:
            continue


def _extract_function_record(program, func) -> FunctionRecord:
    """Convert Ghidra function metadata into a portable Python record."""
    # Step 1: Read the function entry address.
    entry = func.getEntryPoint()
    # Step 2: Copy name, RVA, parameter count, and signature into a safe record.
    return FunctionRecord(
        name=_safe_str(func.getName()),
        entry=_safe_str(entry),
        rva=_to_hex_offset(program, entry),
        parameter_count=int(func.getParameterCount()),
        signature=_safe_str(func.getSignature()),
    )


def _count_params_from_signature(signature: str) -> Optional[int]:
    """Best-effort parameter count extracted from a decompiled signature."""
    # Find the first parenthesized signature section.
    match = re.search(r"\((.*)\)", signature)
    if not match:
        return None
    # Step 1: Remove whitespace around the full parameter list.
    content = match.group(1).strip()
    if not content or content == "void":
        return 0
    # Step 2: Count non-empty comma-separated parameters.
    return len([p for p in content.split(",") if p.strip()])


def _decompile_signature_and_count(decomp_ifc, func) -> Tuple[Optional[str], Optional[int]]:
    """Decompile a function when Ghidra's basic parameter count is unreliable."""
    try:
        # Give decompilation one minute and ignore incomplete results.
        result = decomp_ifc.decompileFunction(func, 60, None)
        if not result or not result.decompileCompleted():
            return None, None
        decompiled_fn = result.getDecompiledFunction()
        if decompiled_fn is None:
            return None, None
        signature = _safe_str(decompiled_fn.getSignature())
        return signature, _count_params_from_signature(signature)
    except Exception:
        return None, None


def _extract_function_record_with_fallback(program, func, decomp_ifc) -> FunctionRecord:
    """Prefer the decompiled parameter count if Ghidra reports no parameters."""
    # Step 1: Extract basic Ghidra function metadata first.
    record = _extract_function_record(program, func)
    # Step 2: Keep this record when Ghidra already has a parameter count.
    if record.parameter_count != 0:
        return record
    # Step 3: Try decompilation before accepting an unknown count.
    decomp_sig, decomp_count = _decompile_signature_and_count(decomp_ifc, func)
    if decomp_sig is None or decomp_count is None:
        return record
    # Step 4: Replace parameter fields only when decompilation succeeded.
    return FunctionRecord(
        name=record.name,
        entry=record.entry,
        rva=record.rva,
        parameter_count=int(decomp_count),
        signature=decomp_sig,
    )


def _analyze_program(flat_api, keyword: str) -> dict:
    """Find keyword string cross-references and collect candidate functions."""
    # Step 1: Resolve Ghidra's program and reference managers.
    program = flat_api.getCurrentProgram()
    listing = program.getListing()
    function_manager = program.getFunctionManager()
    reference_manager = program.getReferenceManager()

    diagnostics = {
        "language": _safe_str(program.getLanguageID()),
        "compiler": _safe_str(program.getCompilerSpec().getCompilerSpecID()),
        "image_base": _safe_str(program.getImageBase()),
        "function_count": int(function_manager.getFunctionCount()),
        "defined_strings": 0,
        "keyword_string_matches": 0,
        "references_to_keyword_strings": 0,
        "references_outside_functions": 0,
    }

    try:
        from ghidra.framework import Application
        # Step 2: Capture Ghidra version details for diagnostics.
        diagnostics["ghidra_version"] = _safe_str(Application.getApplicationVersion())
    except Exception:
        diagnostics["ghidra_version"] = "unknown"

    from ghidra.app.decompiler import DecompInterface
    # Step 3: Initialize the decompiler for parameter-count fallback checks.
    decomp_ifc = DecompInterface()
    decomp_ifc.openProgram(program)

    keyword_lc = keyword.lower()
    unique_function_keys: Set[str] = set()
    unique_functions: List[FunctionRecord] = []
    candidate_three_arg: Dict[str, FunctionRecord] = {}

    try:
        # Step 4: Enumerate every defined string.
        for data in _iter_defined_strings(listing):
            diagnostics["defined_strings"] += 1
            value_text = _safe_str(data.getValue())
            # Step 5: Keep only strings containing the selected keyword.
            if keyword_lc not in value_text.lower():
                continue
            diagnostics["keyword_string_matches"] += 1

            # Step 6: Follow all cross-references to the matching string.
            refs_iter = reference_manager.getReferencesTo(data.getAddress())
            while refs_iter.hasNext():
                ref = refs_iter.next()
                diagnostics["references_to_keyword_strings"] += 1
                # Step 7: Determine which function contains the reference.
                from_func = function_manager.getFunctionContaining(ref.getFromAddress())
                if from_func is None:
                    diagnostics["references_outside_functions"] += 1
                    continue
                # Step 8: Extract a function record, with decompiler fallback.
                func_record = _extract_function_record_with_fallback(program, from_func, decomp_ifc)
                func_key = func_record.entry
                # Step 9: Deduplicate by function entry address.
                if func_key not in unique_function_keys:
                    unique_function_keys.add(func_key)
                    unique_functions.append(func_record)
                # Flutter's certificate-chain verifier is identified by its
                # stable three-parameter signature shape.
                # Step 10: Record three-parameter functions as preferred candidates.
                if func_record.parameter_count == 3:
                    candidate_three_arg[func_key] = func_record
    finally:
        try:
            # Step 11: Always release the decompiler resources.
            decomp_ifc.dispose()
        except Exception:
            pass

    return {
        "unique_functions_on_xrefs": [asdict(f) for f in sorted(unique_functions, key=lambda f: f.entry)],
        "candidate_functions_param_count_3": [asdict(f) for f in sorted(candidate_three_arg.values(), key=lambda f: f.entry)],
        "diagnostics": diagnostics,
    }


@contextlib.contextmanager
def _java_output(verbose: bool):
    """Suppress PyGhidra console noise unless verbose diagnostics are enabled."""
    # Step 1: In verbose mode, pass status messages straight to the console.
    if verbose:
        yield lambda message: print(message, flush=True)
        return

    # Step 2: Hide Ghidra/JNI output while preserving stderr for our status lines.
    devnull_fd = os.open(os.devnull, os.O_WRONLY)
    saved_out = os.dup(1)
    saved_err = os.dup(2)
    os.dup2(devnull_fd, 1)
    os.dup2(devnull_fd, 2)
    os.close(devnull_fd)

    def write_status(message: str) -> None:
        try:
            # Step 3: Write status separately so hidden Java output stays hidden.
            os.write(saved_err, (message + "\n").encode("utf-8", errors="replace"))
        except OSError:
            pass

    try:
        yield write_status
    finally:
        # Step 4: Restore both standard streams before leaving the context.
        sys.stdout.flush()
        sys.stderr.flush()
        os.dup2(saved_out, 1)
        os.dup2(saved_err, 2)
        os.close(saved_out)
        os.close(saved_err)


@contextlib.contextmanager
def _progress_heartbeat(write_status: Callable[[str], None], interval: int = 15):
    """Print periodic status updates while Ghidra analysis is running."""
    # Step 1: Create a stop signal shared with the heartbeat thread.
    stopped = threading.Event()
    started = time.monotonic()

    def heartbeat() -> None:
        # Step 2: Wait for the interval, then print elapsed analysis time.
        while not stopped.wait(interval):
            elapsed = int(time.monotonic() - started)
            write_status(f"[*] Ghidra analysis still running ({elapsed}s elapsed) ...")

    thread = threading.Thread(target=heartbeat, name="ghidra-progress", daemon=True)
    # Step 3: Start a daemon thread so it cannot block process shutdown.
    thread.start()
    try:
        yield
    finally:
        # Step 4: Stop the thread and wait briefly for clean termination.
        stopped.set()
        thread.join(timeout=1)


def _package_version(name: str) -> str:
    """Read an installed package version for the debug report."""
    # Step 1: Return the installed package version.
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        # Step 2: Report the package as missing instead of raising.
        return "not installed"


def _binary_diagnostics(binary_path: Path, keyword: str) -> dict:
    """Hash the input and count raw keyword matches for support reports."""
    # Step 1: Initialize streaming hash and match counters.
    digest = hashlib.sha256()
    raw_keyword_matches = 0
    keyword_bytes = keyword.encode("utf-8")
    overlap = b""
    with binary_path.open("rb") as stream:
        # Step 2: Read the binary in chunks to avoid loading it completely.
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
            # Step 3: Preserve one keyword-sized overlap between chunks.
            searchable = overlap + chunk
            raw_keyword_matches += searchable.lower().count(keyword_bytes.lower())
            keep = max(len(keyword_bytes) - 1, 0)
            overlap = searchable[-keep:] if keep else b""
    return {
        "path": str(binary_path),
        "size": binary_path.stat().st_size,
        "sha256": digest.hexdigest(),
        "raw_keyword_matches": raw_keyword_matches,
    }


def _write_debug_report(path: Path, payload: dict) -> None:
    """Write diagnostic metadata as formatted JSON."""
    # Step 1: Resolve the report path and create any missing directories.
    path = path.expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[+] Debug report: {path}")


def _open_program_with_fallbacks(pyghidra_mod, binary_path: str, project_dir: str, project_name: str):
    """Open a Ghidra project, retrying without project options if PyGhidra rejects them."""
    # Step 1: Try the detailed project API first.
    attempts = [
        {"binary_path": binary_path, "project_location": project_dir, "project_name": project_name, "analyze": True},
        {"binary_path": binary_path, "analyze": True},
    ]
    last_error = None
    for params in attempts:
        try:
            # Step 2: Return immediately if this parameter set succeeds.
            return pyghidra_mod.open_program(**params)
        except TypeError as exc:
            # Step 3: Remember a version/API mismatch and try the fallback.
            last_error = exc
    # Step 4: Fail clearly when neither supported opening style works.
    raise RuntimeError(f"Unable to open program with pyghidra.open_program: {last_error}")


def _js_escape(text: str) -> str:
    """Sanitize decompiler text before embedding it in generated JavaScript."""
    # Prevent JavaScript line comments or block-comment closures from corrupting output.
    return text.replace("*/", "* /").replace("\n", " ").replace("\r", "")


def generate_js(candidates: list[dict], module_name: str) -> str:
    """Render a Frida script that hooks each discovered candidate RVA."""
    # Step 1: Serialize candidate metadata into the generated JavaScript array.
    lines = ["var HOOK_CANDIDATES = ["]
    for i, fn in enumerate(candidates):
        # Step 2: Add separators only between array entries.
        comma = "," if i < len(candidates) - 1 else ""
        sig = _js_escape(fn.get("signature", ""))
        lines.append(
            f'  {{ name: "{fn["name"]}", rva: "{fn["rva"]}", '
            f'params: {fn["parameter_count"]}, sig: "{sig}" }}{comma}'
        )
    lines.append("];")
    # Step 3: Join each line into one JavaScript block.
    candidates_block = "\n".join(lines)
    return f'''// Generated by flutter_ssl_pinning.py
// Candidate RVAs are relative to the target libflutter module base.
"use strict";
var TARGET_MODULE = "{module_name}";
{candidates_block}

// Step 4: Detect whether this Frida build uses the Frida 17 module API.
var IS_FRIDA_17 = typeof Module.getGlobalExportByName === "function";

function _findModuleExport(libName, symName) {{
    try {{
        // Step 5: Use Frida 17's module instance export lookup.
        if (IS_FRIDA_17) {{
            var m = Process.findModuleByName(libName);
            return m ? m.findExportByName(symName) : null;
        }}
        return Module.findExportByName(libName, symName);
    }} catch (_) {{ return null; }}
}}

function _findGlobalExport(symName) {{
    try {{
        // Step 6: Resolve a global export using the active Frida API.
        if (IS_FRIDA_17) {{
            return Module.getGlobalExportByName(symName);
        }}
        return Module.findExportByName(null, symName);
    }} catch (_) {{ return null; }}
}}

function _findExportInModule(moduleObj, symName) {{
    try {{
        // Step 7: Search an export inside one enumerated module.
        if (IS_FRIDA_17) {{
            return moduleObj.findExportByName(symName);
        }}
        return Module.findExportByName(moduleObj.name, symName);
    }} catch (_) {{ return null; }}
}}

function _resolveDlopen() {{
    // Step 8: Prepare common dynamic-loader library and symbol names.
    var libNames    = ["libdl.so", "libdl-android.so"];
    var symNames    = ["android_dlopen_ext", "dlopen"];
    var linkerNames = ["linker64", "linker"];
    var linkerSyms  = ["android_dlopen_ext", "__loader_android_dlopen_ext", "dlopen"];

    // Step 9: Search known loader libraries for dlopen symbols.
    for (var li = 0; li < libNames.length; li++)
        for (var si = 0; si < symNames.length; si++) {{
            var ep = _findModuleExport(libNames[li], symNames[si]);
            if (ep) return ep;
        }}

    // Step 10: Search linker modules as a fallback.
    for (var li2 = 0; li2 < linkerNames.length; li2++)
        for (var si2 = 0; si2 < linkerSyms.length; si2++) {{
            var ep2 = _findModuleExport(linkerNames[li2], linkerSyms[si2]);
            if (ep2) return ep2;
        }}

    // Step 11: Search the global export namespace.
    for (var si3 = 0; si3 < symNames.length; si3++) {{
        var ep3 = _findGlobalExport(symNames[si3]);
        if (ep3) return ep3;
    }}

    // Step 12: Enumerate modules as the final loader-symbol fallback.
    var found = null;
    Process.enumerateModules().forEach(function (m) {{
        if (found) return;
        for (var si4 = 0; si4 < symNames.length; si4++) {{
            var ep4 = _findExportInModule(m, symNames[si4]);
            if (ep4) {{ found = ep4; break; }}
        }}
    }});
    return found;
}}

function hookCandidate(mod, candidate) {{
    // Step 13: Compute the absolute candidate address from the module base.
    var addr = mod.base.add(candidate.rva);
    // Step 14: Reject addresses outside the mapped module.
    if (addr.compare(mod.base.add(mod.size)) >= 0) {{
        return;
    }}
    try {{
        // Step 15: Attach an interceptor to the candidate function.
        Interceptor.attach(addr, {{
            onLeave: function (retval) {{
                // Step 16: Replace the return value with SSL_VERIFY_OK (1).
                retval.replace(ptr(1));
            }}
        }});
    }} catch (e) {{ }}
}}

function bypassSslPinning(mod) {{
    // Step 17: Hook every discovered candidate for this module.
    HOOK_CANDIDATES.forEach(function (c) {{ hookCandidate(mod, c); }});
    console.log("[+] SSL pinning bypassed on " + mod.name + " @ " + mod.base);
}}

var mod = Process.findModuleByName(TARGET_MODULE);
// Step 18: Hook immediately when the Flutter module is already loaded.
if (mod) {{
    bypassSslPinning(mod);
}} else {{
    // Step 19: Otherwise locate dlopen and wait for the module to load.
    var dlopenPtr = _resolveDlopen();
    if (dlopenPtr) {{
        var listener = Interceptor.attach(dlopenPtr, {{
            onEnter: function (args) {{
                // Step 20: Clear target state for this dlopen call.
                this.isTarget = false;
                if (args[0].isNull()) return;
                // Step 21: Inspect the library path supplied to dlopen.
                var path = args[0].readCString();
                if (path && path.indexOf("{module_name}") !== -1) {{
                    this.isTarget = true;
                }}
            }},
            onLeave: function (retval) {{
                // Step 22: Ignore dlopen calls for unrelated modules.
                if (!this.isTarget) return;
                // Step 23: Wait briefly by checking whether load completed.
                var loadedMod = Process.findModuleByName(TARGET_MODULE);
                if (loadedMod) {{
                    // Step 24: Hook the loaded module and detach the listener.
                    bypassSslPinning(loadedMod);
                    listener.detach();
                }}
            }}
        }});
    }}
}}
'''

def generate_lua(candidates: list[dict], module_name: str) -> str:
    """Render a Renef script that patches each candidate at runtime."""
    # Step 1: Build a Lua table containing candidate names and RVAs.
    lines = ["local HOOK_CANDIDATES = {"]
    for i, fn in enumerate(candidates):
        # Step 2: Add commas only between Lua table entries.
        comma = "," if i < len(candidates) - 1 else ""
        lines.append(
            f'  {{ name = "{fn["name"]}", rva = {fn["rva"]}, '
            f'params = {fn["parameter_count"]} }}{comma}'
        )
    lines.append("}")
    candidates_block = "\n".join(lines)

    return f'''-- Generated by flutter_ssl_pinning.py
-- Candidate RVAs are relative to the target libflutter module base.
local TARGET_MODULE = "{module_name}"

{candidates_block}

-- Step 3: Find the target module before calculating candidate addresses.
local base = Module.find(TARGET_MODULE)
if not base then
    print("[-] Module not found: " .. TARGET_MODULE)
    return
end

print("[*] SSL pinning bypass starting (" .. #HOOK_CANDIDATES .. " candidate(s))")
print(string.format("[+] %s found at: 0x%x", TARGET_MODULE, base))

-- Step 4: Explain the ARM64 instruction patch applied below.
-- ssl_crypto_x509_session_verify_cert_chain returns bool: true (1) = success.
-- Patch the function entry to: MOV X0, #1 ; RET
-- This avoids hook trampoline issues entirely.
-- MOV X0, #1 = \\x20\\x00\\x80\\xd2  (ARM64 little-endian)
-- RET         = \\xc0\\x03\\x5f\\xd6
-- Step 5: Patch every candidate function entry.
for _, candidate in ipairs(HOOK_CANDIDATES) do
    -- Step 6: Convert each RVA into an absolute process address.
    local addr = base + candidate.rva
    -- Step 7: Replace the function prologue with MOV X0, #1; RET.
    Memory.patch(addr, "\\x20\\x00\\x80\\xd2\\xc0\\x03\\x5f\\xd6")
    print(string.format("[+] Patched %s @ 0x%x", candidate.name, addr))
end

print("[+] Done.")
'''


def main() -> int:
    """Parse CLI arguments, analyze the binary, and write bypass scripts."""
    # Step 1: Define every command-line option.
    parser = argparse.ArgumentParser(
        description="libflutter.so -> PyGhidra SSL recon -> Frida bypass script"
    )
    parser.add_argument("binary", help="Path to libflutter.so")
    parser.add_argument("output", nargs="?", default="flutter_ssl_pinning", help="Output base name (generates <name>.js and <name>.lua)")
    parser.add_argument("--module", default="libflutter.so", help="Module name in target process")
    parser.add_argument("--ghidra-install-dir", default=None, help="Ghidra installation directory")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show PyGhidra/Ghidra output and Python tracebacks")
    parser.add_argument(
        "--debug-report",
        nargs="?",
        const="flutter_ssl_pinning.debug.json",
        metavar="PATH",
        help="Write a portable JSON diagnostic report (default: flutter_ssl_pinning.debug.json)",
    )
    parser.add_argument("--keep-project", action="store_true", help="Keep the temporary Ghidra project for inspection")
    # Step 2: Parse all values supplied by the user.
    args = parser.parse_args()

    # Step 3: Resolve and validate the input binary path.
    binary_path_obj = Path(args.binary).expanduser().resolve()
    if not binary_path_obj.exists():
        sys.exit(f"[!] Binary not found: {binary_path_obj}")

    # Step 4: Initialize analysis constants and timing.
    binary_path = str(binary_path_obj)
    keyword = "ssl_client"
    started = time.monotonic()
    # Step 5: Collect environment and binary metadata before analysis.
    debug_payload = {
        "environment": {
            "os": platform.platform(),
            "python": sys.version,
            "pyghidra": _package_version("pyghidra"),
            "jpype1": _package_version("jpype1"),
            "ghidra_install_dir": args.ghidra_install_dir or os.environ.get("GHIDRA_INSTALL_DIR"),
        },
        "binary": _binary_diagnostics(binary_path_obj, keyword),
        "analysis": {},
    }

    # Keep Ghidra projects only when requested; otherwise use a temporary directory.
    project_parent = Path("ghidra_projects").resolve() if args.keep_project else None
    if project_parent:
        project_parent.mkdir(parents=True, exist_ok=True)
    project_dir = tempfile.mkdtemp(prefix="flutter_ssl_recon_", dir=project_parent)

    warnings.filterwarnings("ignore", category=DeprecationWarning)
    # Step 6: Tell the user that Ghidra work is starting.
    print(f"[*] Analyzing {binary_path_obj.name} ...", flush=True)
    print("[*] First-time Ghidra analysis commonly takes 2-5 minutes.", flush=True)

    try:
        # Step 7: Import PyGhidra only after basic input validation succeeds.
        import pyghidra

        with _java_output(args.verbose) as write_status:
            # Step 8: Start PyGhidra and apply optional install/config values.
            write_status("[*] Starting PyGhidra ...")
            start_options = {"verbose": args.verbose}
            if args.ghidra_install_dir:
                start_options["install_dir"] = Path(args.ghidra_install_dir).expanduser().resolve()
            pyghidra.start(**start_options)
            write_status("[*] PyGhidra started; importing and analyzing the ELF ...")

            # Step 9: Run a heartbeat around the potentially slow analysis.
            with _progress_heartbeat(write_status):
                with _open_program_with_fallbacks(
                    pyghidra, binary_path, project_dir, "flutter_ssl_recon"
                ) as flat_api:
                    # Step 10: Search Ghidra data and cross-references for candidates.
                    report = _analyze_program(flat_api, keyword)

            write_status(f"[*] Ghidra analysis completed in {time.monotonic() - started:.1f}s.")
    except Exception as exc:
        # Step 11: Record the exception details in the optional debug report.
        debug_payload["error"] = {
            "type": type(exc).__name__,
            "message": _safe_str(exc),
            "traceback": traceback.format_exc(),
        }
        debug_payload["duration_seconds"] = round(time.monotonic() - started, 3)
        if args.debug_report:
            _write_debug_report(Path(args.debug_report), debug_payload)
        # Step 12: Print a concise fatal error and retry guidance.
        print(f"[!] Analysis failed: {type(exc).__name__}: {_safe_str(exc)}", file=sys.stderr)
        if args.verbose:
            traceback.print_exc()
        else:
            print("[!] Re-run with --verbose --debug-report and attach the log plus JSON report.", file=sys.stderr)
        return 1
    finally:
        # Step 13: Preserve or remove the temporary Ghidra project.
        if args.keep_project:
            print(f"[*] Kept Ghidra project: {project_dir}")
        else:
            shutil.rmtree(project_dir, ignore_errors=True)

    # Step 14: Add successful analysis timing and diagnostics to the report.
    debug_payload["analysis"] = report.get("diagnostics", {})
    debug_payload["duration_seconds"] = round(time.monotonic() - started, 3)
    if args.debug_report:
        _write_debug_report(Path(args.debug_report), debug_payload)

    # Prefer the three-parameter candidates, but preserve xref functions as
    # a fallback for binaries with incomplete decompiler parameter metadata.
    # Step 15: Prefer strong three-parameter candidates.
    candidates = report.get("candidate_functions_param_count_3", [])
    # Step 16: Fall back to all xref-containing functions when needed.
    if not candidates:
        candidates = report.get("unique_functions_on_xrefs", [])
    # Step 17: Remove candidates that cannot be converted to a usable RVA.
    candidates = [fn for fn in candidates if fn.get("rva")]

    if not candidates:
        # Step 18: Report useful scan counters if no candidate was found.
        diag = report.get("diagnostics", {})
        print("[!] Candidate scan finished with zero results.", file=sys.stderr)
        print(
            "[!] Diagnostics: "
            f"raw keyword={debug_payload['binary']['raw_keyword_matches']}, "
            f"defined strings={diag.get('defined_strings', 0)}, "
            f"keyword strings={diag.get('keyword_string_matches', 0)}, "
            f"xrefs={diag.get('references_to_keyword_strings', 0)}, "
            f"functions={diag.get('function_count', 0)}",
            file=sys.stderr,
        )
        if not args.debug_report:
            print("[!] Re-run with --verbose --debug-report and attach the log plus JSON report.", file=sys.stderr)
        return 2

    # Step 19: Print each selected candidate before writing output.
    print(f"[+] Found {len(candidates)} candidate(s):")
    for fn in candidates:
        print(f"    {fn['name']}  RVA={fn['rva']}  params={fn['parameter_count']}")

    # Resolve the base name once and replace only the output suffix.
    # Step 20: Render both generated scripts.
    js_text = generate_js(candidates, args.module)
    output_base = Path(args.output).expanduser().resolve().with_suffix("")
    output_base.parent.mkdir(parents=True, exist_ok=True)
    # Step 21: Write the Frida JavaScript file.
    output_path = output_base.with_suffix(".js")
    output_path.write_text(js_text, encoding="utf-8")

    # Step 22: Write the Renef Lua file.
    lua_output_path = output_base.with_suffix(".lua")
    lua_text = generate_lua(candidates, args.module)
    lua_output_path.write_text(lua_text, encoding="utf-8")

    # Step 23: Confirm output locations and show launch commands.
    print(f"[+] Written: {output_path}")
    print(f"[+] Written: {lua_output_path}")
    print(f"\n    frida -U -f <package> -l {output_path.name}")
    print(f"    renef -s <package> -l {lua_output_path.name}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
