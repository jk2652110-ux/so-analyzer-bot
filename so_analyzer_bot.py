#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
.so Analyzer Bot (fixed + full working)
  1) Import Lib  -> Ghidra headless se decompiled C dump
  2) Structure   -> ELF header + sections + program headers
  3) Offsets     -> exported function/variable offsets
Auto-restart: har 5 ghante 57 minute (5:57)
"""

import os
import sys
import re
import json
import gzip
import time
import shutil
import asyncio
import threading
import subprocess
import tempfile

from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import (
    ApplicationBuilder,
    CommandHandler,
    MessageHandler,
    CallbackQueryHandler,
    filters,
    ContextTypes,
)

# ---- Token: pehle SECRET se, warna file ke andar se ----
TOKEN = os.getenv("TELEGRAM_TOKEN") or "9234035952:AAHR58GzTeZ4mzRNaKr4vzA3v1F1l1A35Io"

# ---- Ghidra (runner par $HOME/ghidra me install hoti hai) ----
GHIDRA_ANALYZE = os.getenv("GHIDRA_ANALYZE") or os.path.expanduser("~/ghidra/support/analyzeHeadless")
GHIDRA_SCRIPTS = os.getenv("GHIDRA_SCRIPTS") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "ghidra_scripts"
)
GHIDRA_SCRIPT = "ExportDecompiledC.java"

RESTART_SECONDS = 5 * 3600 + 57 * 60  # 5:57 = 21420 sec
GHIDRA_TIMEOUT = 5400  # seconds (90 min — bade .so ke liye)

WORK_DIR = os.path.join(tempfile.gettempdir(), "so_analyzer")
os.makedirs(WORK_DIR, exist_ok=True)

STATE_FILE = os.path.join(WORK_DIR, "state.json")
user_files = {}  # user_id -> {"path": ..., "name": ...}


# ----------------------------------------------------------
# State persist (5:57 restart ke baad file yaad rahe)
# ----------------------------------------------------------
def load_state():
    try:
        with open(STATE_FILE, "r") as f:
            data = json.load(f)
        for uid, info in data.items():
            if info.get("path") and os.path.exists(info["path"]):
                user_files[uid] = info
    except Exception:
        pass


def save_state():
    try:
        with open(STATE_FILE, "w") as f:
            json.dump(user_files, f)
    except Exception:
        pass


# ----------------------------------------------------------
# AUTO RESTART — har 5 ghante 57 minute (5:57)
# ----------------------------------------------------------
def auto_restart():
    time.sleep(RESTART_SECONDS)
    print("⏰ 5:57 poore — bot auto-restart ho raha hai...", flush=True)
    os.execl(sys.executable, sys.executable, *sys.argv)


# ----------------------------------------------------------
# Helpers
# ----------------------------------------------------------
def get_main_keyboard():
    keyboard = [
        [
            InlineKeyboardButton("📦 Import Lib (Dump C)", callback_data="import_lib"),
            InlineKeyboardButton("🏗️ Structure", callback_data="structure"),
        ],
        [InlineKeyboardButton("📍 Offsets", callback_data="offsets")],
        [InlineKeyboardButton("📋 Extract Functions", callback_data="functions")],
    ]
    return InlineKeyboardMarkup(keyboard)


def run_cmd(cmd, timeout=600, env=None):
    r = subprocess.run(
        cmd, capture_output=True, text=True, errors="replace",
        timeout=timeout, env=env,
    )
    return r


def readelf(args, path):
    exe = shutil.which("readelf")
    if not exe:
        raise RuntimeError("readelf nahi mila — runner par binutils install hai, local chalane par `pkg install binutils` karo.")
    r = run_cmd([exe] + args + [path], timeout=300)
    if r.returncode != 0:
        raise RuntimeError("readelf fail: " + (r.stderr or r.stdout or "")[:500])
    return r.stdout


def out_path(ext):
    return os.path.join(WORK_DIR, f"out_{int(time.time()*1000)}{ext}")


# ----------------------------------------------------------
# 1) Import Lib — Ghidra headless decompile
# ----------------------------------------------------------
def _ghidra_error(r):
    blob = (r.stderr or "") + "\n" + (r.stdout or "")
    # Poori log Actions me dikhao (debug ke liye)
    print("---- Ghidra headless output (tail) ----\n" + blob[-8000:], flush=True)
    err = [l for l in blob.splitlines()
           if re.search(r"\berror\b|exception|not found|failed|cannot|unable", l, re.I)]
    if err:
        return "\n".join(err[-30:])[:1500]
    return blob[-1500:]


def decompile_to_c(input_path, uid):
    if not (os.path.exists(GHIDRA_ANALYZE) and os.access(GHIDRA_ANALYZE, os.X_OK)):
        raise RuntimeError(f"Ghidra analyzeHeadless nahi mili: {GHIDRA_ANALYZE}")
    script_full = os.path.join(GHIDRA_SCRIPTS, GHIDRA_SCRIPT)
    if not os.path.exists(script_full):
        raise RuntimeError(f"Ghidra script nahi mili: {script_full}")

    # Script naam ke 3 tarike se try karo (naam / bina .java / full path)
    attempts = [GHIDRA_SCRIPT, GHIDRA_SCRIPT.replace(".java", ""), script_full]
    last_err = None

    for i, script in enumerate(attempts, 1):
        out_c = out_path(".c")
        if os.path.exists(out_c):
            os.remove(out_c)
        proj = os.path.join(WORK_DIR, f"proj_{uid}_{int(time.time())}_{i}")
        os.makedirs(proj, exist_ok=True)  # Ghidra ko project dir pehle se chahiye
        env = dict(os.environ)
        env["GHIDRA_OUT"] = out_c

        # scriptPath SABSE PEHLE (taaki script discovery me aa jaye)
        cmd = [
            GHIDRA_ANALYZE, proj, "AnProj",
            "-scriptPath", GHIDRA_SCRIPTS,
            "-import", input_path,
            "-deleteProject",
            "-postScript", script,
        ]
        try:
            r = run_cmd(cmd, timeout=GHIDRA_TIMEOUT, env=env)
        finally:
            shutil.rmtree(proj, ignore_errors=True)

        if os.path.exists(out_c) and os.path.getsize(out_c) > 0:
            return out_c
        last_err = _ghidra_error(r)

    raise RuntimeError("Ghidra decompile fail:\n" + (last_err or "koi output nahi bana"))


# ----------------------------------------------------------
# 2) Structure — ELF header + sections + program headers
# ----------------------------------------------------------
def elf_structure(path):
    head = readelf(["-h"], path)
    sections = readelf(["-SW"], path)
    phdrs = readelf(["-lW"], path)
    text = (
        f"ELF STRUCTURE — {os.path.basename(path)}\n"
        f"{'=' * 50}\n\n"
        f"[ELF HEADER]\n{head}\n"
        f"[SECTION HEADERS]\n{sections}\n"
        f"[PROGRAM HEADERS]\n{phdrs}"
    )
    p = out_path("_structure.txt")
    with open(p, "w", errors="replace") as f:
        f.write(text)
    return p


# ----------------------------------------------------------
# NEW: Extract function names from decompiled C file
# ----------------------------------------------------------
def extract_functions(c_path: str) -> list:
    """Parse a decompiled C file and extract all function declarations.
    Looks for patterns like: __int64 sub_1C4910(); void sub_1C4920(); etc."""
    funcs = []
    try:
        with open(c_path, "r", errors="replace") as f:
            content = f.read()
        # Match function declarations: return_type name(params);
        # Patterns: __int64 sub_ABC(), void sub_ABC(), int sub_ABC(unsigned int a1), etc.
        pattern = r"(__int64|int|void|char|long|float|double|__int128|__uint128|__off64_t)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\("
        matches = re.findall(pattern, content, re.MULTILINE)
        for ret_type, name in matches:
            # Skip common keywords and types that aren't function names
            if name.startswith("_") or name in ("void", "int", "char", "long", "float", "double", "struct", "union", "enum", "return", "if", "for", "while", "case", "default", "switch", "break", "continue", "return", "sizeof", "const", "static", "extern", "inline", "restrict", "register", "typedef", "namespace", "using", "template", "class", "public", "private", "protected", "virtual", "override", "final", "delete", "new", "malloc", "free", "calloc", "realloc", "main", "WinMain", "DllMain", "entry", "_init", "_fini", "_start", "_fini_array", "init", "fini"):
                continue
            # Only keep names that look like function names (sub_ prefix or camelCase or UPPER)
            if not (name.startswith("sub_") or name.isupper() or (name[0].islower() and "_" not in name[:3])):
                continue
            funcs.append(name)
    except Exception as e:
        print(f"Extract functions error: {e}", flush=True)
    # Remove duplicates while preserving order
    seen = set()
    uniq = []
    for f in funcs:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return uniq
def get_offsets(path):
    out = readelf(["-sW"], path)
    funcs, objs = [], []
    for line in out.splitlines():
        p = line.split()
        if len(p) < 8 or not p[0].endswith(":"):
            continue
        try:
            value = int(p[1], 16)
        except ValueError:
            continue
        if value == 0 or p[6] in ("UND", "ABS"):
            continue
        typ, name = p[3], p[7]
        if typ == "FUNC":
            funcs.append((value, name))
        elif typ == "OBJECT":
            objs.append((value, name, p[2]))
    funcs.sort()
    objs.sort()

    lines = [
        f"📍 OFFSETS — {os.path.basename(path)}",
        f"Functions: {len(funcs)}  |  Variables: {len(objs)}",
        "",
        "--- FUNCTIONS ---",
    ]
    lines += [f"0x{v:016X}  {n}" for v, n in funcs]
    lines += ["", "--- VARIABLES ---"]
    lines += [f"0x{v:016X}  {n}  (size {s})" for v, n, s in objs]

    p = out_path("_offsets.txt")
    with open(p, "w", errors="replace") as f:
        f.write("\n".join(lines))
    summary = f"📍 Offsets ready — {len(funcs)} functions, {len(objs)} variables"
    return summary, p


# ----------------------------------------------------------
# Commands + file
# ----------------------------------------------------------
async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "👋 Welcome to .so Analyzer Bot!\n\n"
        "Mujhe ek .so file bhejein. Uske baad 3 options milenge:\n"
        "1. 📦 Import Lib — Ghidra se decompiled C dump\n"
        "2. 🏗️ Structure — ELF header + sections + program headers\n"
        "3. 📍 Offsets — exported function/variable offsets\n\n"
        "Pehle file bhejo!",
        reply_markup=get_main_keyboard(),
    )


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE):
    doc = update.message.document
    name = doc.file_name or ""
    if not name.lower().endswith(".so"):
        await update.message.reply_text("❌ Sirf .so file bhejein.")
        return

    await update.message.reply_text("⏳ File download ho rahi hai...")
    uid = update.effective_user.id
    try:
        tgfile = await doc.get_file()
        base = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(name))[:80] or "file.so"
        path = os.path.join(WORK_DIR, f"{uid}_{int(time.time())}_{base}")
        await tgfile.download_to_drive(path)
    except Exception as e:
        await update.message.reply_text(
            f"❌ Download fail: {e}\n(File 20MB se chhoti honi chahiye.)"
        )
        return

    user_files[uid] = {"path": path, "name": base}
    save_state()

    await update.message.reply_text(
        f"✅ File mil gayi: {base}\n\nAb batayein aapko kya chahiye:",
        reply_markup=get_main_keyboard(),
    )


# ----------------------------------------------------------
# Buttons
# ----------------------------------------------------------
async def button_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    uid = query.from_user.id
    info = user_files.get(uid)

    if not info or not os.path.exists(info["path"]):
        await query.edit_message_text(
            "❌ File nahi mili. Dobara .so file bhejein.",
            reply_markup=get_main_keyboard(),
        )
        return

    path = info["path"]
    action = query.data
    base = os.path.splitext(info["name"])[0]

    try:
        if action == "import_lib":
            await query.edit_message_text(
                "⏳ Ghidra analysis + decompile chal raha hai...\n"
                "Bade .so par 10–40 min lag sakte hain.\n⏱ 0 min"
            )

            # Har minute progress dikhao (taaki lage na ki atak gaya)
            beat_state = {"n": 0}
            done_flag = {"v": False}

            async def heartbeat():
                while not done_flag["v"]:
                    await asyncio.sleep(60)
                    if done_flag["v"]:
                        break
                    beat_state["n"] += 1
                    try:
                        await context.bot.edit_message_text(
                            chat_id=query.message.chat.id,
                            message_id=query.message.message_id,
                            text=(
                                "⏳ **Ghidra analysis chal rahi hai...**\n\n"
                                f"⏱ **{beat_state['n']} min** — process chal rahi hai, kripya wait karein.\n"
                                "🔄 Bot 5:57 baad apne aap restart karega."
                            ),
                        )
                    except Exception:
                        pass

            hb = asyncio.create_task(heartbeat())
            try:
                out = await asyncio.to_thread(decompile_to_c, path, uid)
            finally:
                done_flag["v"] = True
                hb.cancel()

            size = os.path.getsize(out)
            send_path, fname = out, f"{base}_decompiled.c"
            if size > 40 * 1024 * 1024:
                # Telegram 50MB limit se bachne ke liye gzip
                gz = out + ".gz"
                with open(out, "rb") as fi, gzip.open(gz, "wb") as fo:
                    shutil.copyfileobj(fi, fo)
                send_path, fname = gz, fname + ".gz"

            with open(send_path, "rb") as fh:
                await query.message.reply_document(
                    document=fh,
                    filename=fname,
                    caption="✅ Decompiled C code",
                )
            await query.edit_message_text(
                f"✅ Import Lib complete! ({size} bytes, {beat_state['n']} min)\n\nAur kuch chahiye?",
                reply_markup=get_main_keyboard(),
            )

        elif action == "structure":
            await query.edit_message_text("⏳ Structure nikal rahe hain...")
            out = await asyncio.to_thread(elf_structure, path)
            with open(out, "rb") as fh:
                await query.message.reply_document(
                    document=fh,
                    filename=f"{base}_structure.txt",
                    caption="✅ ELF Structure (header + sections + program headers)",
                )
            await query.edit_message_text(
                "✅ Structure ready!\n\nAur kuch chahiye?",
                reply_markup=get_main_keyboard(),
            )

        elif action == "offsets":
            await query.edit_message_text("⏳ Offsets nikal rahe hain...")
            summary, out = await asyncio.to_thread(get_offsets, path)
            await query.message.reply_text(summary)
            with open(out, "rb") as fh:
                await query.message.reply_document(
                    document=fh,
                    filename=f"{base}_offsets.txt",
                    caption="✅ Offsets list",
                )
            await query.edit_message_text(
                "✅ Offsets ready!\n\nAur kuch chahiye?",
                reply_markup=get_main_keyboard(),
            )

        elif action == "functions":
            await query.edit_message_text("⏳ Functions nikal rahe hain...")
            funcs = extract_functions(path)
            lines = [
                f"📋 FUNCTIONS — {os.path.basename(path)}",
                f"Total Functions: {len(funcs)}",
                "",
                "--- FUNCTIONS ---",
            ]
            lines += [f"{n}" for n in funcs[:100]]  # Show first 100
            if len(funcs) > 100:
                lines += [f"… and {len(funcs) - 100} more functions"]
            p = out_path("_functions.txt")
            with open(p, "w", errors="replace") as f:
                f.write("\n".join(lines))
            await query.message.reply_text("\n".join(lines))
            await query.edit_message_text(
                "✅ Functions extracted!\n\nAur kuch chahiye?",
                reply_markup=get_main_keyboard(),
            )

    except Exception as e:
        await query.edit_message_text(
            f"❌ Error: {str(e)[:800]}",
            reply_markup=get_main_keyboard(),
        )


async def hint_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "Sirf .so file bhejo, ya /start dabao 👇",
        reply_markup=get_main_keyboard(),
    )


async def on_error(update, context):
    print(f"ERROR: {context.error}", flush=True)


# ----------------------------------------------------------
# Main
# ----------------------------------------------------------
def main():
    if not TOKEN or ":" not in TOKEN:
        sys.exit("TELEGRAM_TOKEN set karo (secret ya file).")

    load_state()
    threading.Thread(target=auto_restart, daemon=True).start()

    app = ApplicationBuilder().token(TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, hint_text))
    app.add_handler(CallbackQueryHandler(button_handler))
    app.add_error_handler(on_error)

    print("🤖 Bot chal raha hai... (auto-restart har 5:57)", flush=True)
    app.run_polling()


if __name__ == "__main__":
    main()
