from __future__ import annotations

import os
import re
import shutil
import subprocess
import traceback
import ctypes
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import winreg
import dearpygui.dearpygui as dpg


APP_ICON_PATH = str(Path(__file__).parent / "assets" / "sudouninstaller.ico")
DEFAULT_SCAN_DEPTH = 4
DEFAULT_MIN_CONFIDENCE = 6


DENY_EXACT = {
    r"C:\Windows",
    r"C:\Windows\System32",
    r"C:\Windows\SysWOW64",
    r"C:\Windows\Temp",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData",
    r"C:\Users",
    r"C:\Users\Public",
    r"C:\Users\Public\Documents",
}

SAFE_ROOTS = [
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData",
    r"C:\Users",
    r"C:\Windows\Temp",
    r"C:\Windows\System32\drivers",
    r"C:\Windows\INF",
]

PROTECTED_CONTAINER_PATTERNS = [
    r"^C:\\Users\\[^\\]+\\AppData\\Local$",
    r"^C:\\Users\\[^\\]+\\AppData\\LocalLow$",
    r"^C:\\Users\\[^\\]+\\AppData\\Roaming$",
    r"^C:\\Users\\[^\\]+\\AppData\\Local\\Temp$",
    r"^C:\\Users\\[^\\]+\\Documents$",
    r"^C:\\Users\\[^\\]+\\Downloads$",
    r"^C:\\Users\\[^\\]+\\Saved Games$",
    r"^C:\\Users\\[^\\]+\\Desktop$",
    r"^C:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs$",
    r"^C:\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup$",
    r"^C:\\Users\\[^\\]+\\\.config$",
    r"^C:\\Users\\[^\\]+\\\.cache$",
    r"^C:\\Users\\[^\\]+\\\.local$",
    r"^C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs$",
    r"^C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup$",
]

REGISTRY_SCAN_ROOTS = [
    (winreg.HKEY_CURRENT_USER, r"Software"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node"),
    (winreg.HKEY_CLASSES_ROOT, r""),
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services"),
]

UNINSTALL_ROOTS = [
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
]


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def normalize_path(raw: str) -> str:
    return str(Path(raw).resolve())


def get_tokens(app_name: str, publisher: str) -> list[str]:
    joined = f"{app_name} {publisher}".strip()
    joined = re.sub(r"[^a-zA-Z0-9.\- ]", " ", joined)
    parts = [p.lower() for p in joined.split() if len(p) >= 3]
    unique: list[str] = []
    seen = set()
    for part in parts:
        if part not in seen:
            seen.add(part)
            unique.append(part)
    return unique


def score_match(text: str, tokens: list[str]) -> int:
    candidate = text.lower()
    score = 0
    for token in tokens:
        if token in candidate:
            score += min(5, len(token))
    return score


def is_path_under_root(path: str, root: str) -> bool:
    path_n = normalize_path(path).lower().rstrip("\\")
    root_n = normalize_path(root).lower().rstrip("\\")
    return path_n.startswith(root_n + "\\")


def is_safe_path(path: str) -> bool:
    normalized = normalize_path(path)
    normalized_lower = normalized.lower().rstrip("\\")

    for denied in DENY_EXACT:
        if normalized_lower == denied.lower().rstrip("\\"):
            return False

    for pattern in PROTECTED_CONTAINER_PATTERNS:
        if re.match(pattern, normalized, flags=re.IGNORECASE):
            return False

    return any(is_path_under_root(normalized, root) for root in SAFE_ROOTS)


def list_user_profiles(all_users: bool) -> list[Path]:
    if not all_users:
        return [Path(os.environ.get("USERPROFILE", str(Path.home())))]

    profiles: list[Path] = []
    users_root = Path(r"C:\Users")
    if not users_root.exists():
        return [Path(os.environ.get("USERPROFILE", str(Path.home())))]

    for child in users_root.iterdir():
        if not child.is_dir():
            continue
        if child.name in {"All Users", "Default", "Default User", "Public"}:
            continue
        profiles.append(child)

    return profiles


def optional_roots(profiles: list[Path]) -> list[Path]:
    roots: list[Path] = [
        Path(r"C:\Program Files"),
        Path(r"C:\Program Files (x86)"),
        Path(r"C:\ProgramData"),
        Path(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"),
        Path(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"),
        Path(r"C:\Users\Public\Documents"),
        Path(r"C:\ProgramData\Logs"),
        Path(r"C:\ProgramData\chocolatey"),
        Path(r"C:\Windows\Temp"),
        Path(r"C:\Windows\System32\drivers"),
        Path(r"C:\Windows\INF"),
    ]

    for profile in profiles:
        roots.extend([
            profile / "AppData" / "Local",
            profile / "AppData" / "LocalLow",
            profile / "AppData" / "Roaming",
            profile / "AppData" / "Local" / "Temp",
            profile / "AppData" / "Local" / "Logs",
            profile / "AppData" / "Local" / "Packages",
            profile / "AppData" / "Roaming" / "Microsoft" / "Credentials",
            profile / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs",
            profile / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
            Path(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"),
            profile / "Desktop",
            profile / "Documents",
            profile / "Downloads",
            profile / "Saved Games",
            profile / "AppData" / "Local" / "Microsoft" / "WinGet",
            profile / "scoop",
            profile / "AppData" / "Local" / "Google" / "Chrome" / "User Data",
            profile / "AppData" / "Local" / "Microsoft" / "Edge" / "User Data",
            profile / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles",
            profile / ".config",
            profile / ".cache",
            profile / ".local",
        ])

    deduped: list[Path] = []
    seen = set()
    for root in roots:
        key = str(root).lower()
        if key not in seen:
            seen.add(key)
            deduped.append(root)
    return deduped


@dataclass
class Candidate:
    kind: str
    target: str
    score: int
    reason: str
    selected: bool = True


@dataclass
class InstalledApp:
    name: str
    publisher: str
    install_location: str
    uninstall_string: str
    quiet_uninstall_string: str


def add_candidate(candidates: dict[tuple[str, str], Candidate], candidate: Candidate, min_confidence: int, tokens: list[str]) -> None:
    if candidate.kind == "Path":
        if not is_safe_path(candidate.target):
            return

        path_name = Path(candidate.target).name.lower()
        if not any(t in path_name for t in tokens):
            full_l = candidate.target.lower()
            if not any(t in full_l for t in tokens):
                return

    if candidate.score < min_confidence:
        return

    key = (candidate.kind, candidate.target.lower())
    existing = candidates.get(key)
    if existing is None or candidate.score > existing.score:
        candidates[key] = candidate


def iter_children_limited(root: Path, max_depth: int = 2) -> Iterable[Path]:
    if not root.exists():
        return

    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            continue
        try:
            for child in current.iterdir():
                yield child
                if child.is_dir() and depth < max_depth:
                    stack.append((child, depth + 1))
        except Exception:
            continue


def scan_paths(tokens: list[str], roots: list[Path], min_confidence: int, candidates: dict[tuple[str, str], Candidate]) -> None:
    for root in roots:
        if not root.exists():
            continue

        for child in iter_children_limited(root, max_depth=DEFAULT_SCAN_DEPTH):
            child_score = score_match(str(child), tokens)
            if child_score >= min_confidence:
                add_candidate(candidates, Candidate("Path", str(child), child_score, "Matched path"), min_confidence, tokens)


def reg_hive_name(hive: int) -> str:
    mapping = {
        winreg.HKEY_CURRENT_USER: "HKCU",
        winreg.HKEY_LOCAL_MACHINE: "HKLM",
        winreg.HKEY_CLASSES_ROOT: "HKCR",
    }
    return mapping.get(hive, "HK")


def scan_registry(tokens: list[str], min_confidence: int, candidates: dict[tuple[str, str], Candidate]) -> None:
    def walk(hive: int, key_path: str, depth: int) -> None:
        if depth > 3:
            return

        try:
            key = winreg.OpenKey(hive, key_path)
        except Exception:
            return

        with key:
            try:
                sub_count, value_count, _ = winreg.QueryInfoKey(key)
            except Exception:
                return

            for i in range(value_count):
                try:
                    value_name, value_data, _ = winreg.EnumValue(key, i)
                except OSError:
                    continue
                line = f"{key_path}::{value_name}:{value_data}"
                score = score_match(line, tokens)
                target = f"{reg_hive_name(hive)}\\{key_path}::{value_name}".strip("\\")
                add_candidate(candidates, Candidate("RegistryValue", target, score, "Matched registry value"), min_confidence, tokens)

            for i in range(sub_count):
                try:
                    sub_name = winreg.EnumKey(key, i)
                except OSError:
                    continue
                child_path = f"{key_path}\\{sub_name}".strip("\\")
                score = score_match(child_path, tokens)
                target = f"{reg_hive_name(hive)}\\{child_path}".strip("\\")
                add_candidate(candidates, Candidate("RegistryKey", target, score, "Matched registry key"), min_confidence, tokens)
                walk(hive, child_path, depth + 1)

    for hive, root in REGISTRY_SCAN_ROOTS:
        walk(hive, root, 0)


def parse_hive_path(path_text: str) -> tuple[int, str] | None:
    if path_text.startswith("HKCU\\"):
        return winreg.HKEY_CURRENT_USER, path_text[5:]
    if path_text.startswith("HKLM\\"):
        return winreg.HKEY_LOCAL_MACHINE, path_text[5:]
    if path_text.startswith("HKCR\\"):
        return winreg.HKEY_CLASSES_ROOT, path_text[5:]
    return None


def delete_registry_tree(hive: int, sub_path: str) -> None:
    try:
        with winreg.OpenKey(hive, sub_path, 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                except OSError:
                    break
                delete_registry_tree(hive, f"{sub_path}\\{child}")
    except FileNotFoundError:
        return

    winreg.DeleteKey(hive, sub_path)


def read_installed_apps() -> list[InstalledApp]:
    apps: list[InstalledApp] = []

    for hive, root in UNINSTALL_ROOTS:
        try:
            uninstall_key = winreg.OpenKey(hive, root)
        except Exception:
            continue

        with uninstall_key:
            try:
                count, _, _ = winreg.QueryInfoKey(uninstall_key)
            except Exception:
                continue

            for i in range(count):
                try:
                    sub_name = winreg.EnumKey(uninstall_key, i)
                    sub_key = winreg.OpenKey(uninstall_key, sub_name)
                except OSError:
                    continue

                with sub_key:
                    try:
                        name = str(winreg.QueryValueEx(sub_key, "DisplayName")[0]).strip()
                    except OSError:
                        name = ""

                    if not name:
                        continue

                    try:
                        publisher = str(winreg.QueryValueEx(sub_key, "Publisher")[0]).strip()
                    except OSError:
                        publisher = ""

                    try:
                        install_location = str(winreg.QueryValueEx(sub_key, "InstallLocation")[0]).strip()
                    except OSError:
                        install_location = ""

                    try:
                        uninstall_string = str(winreg.QueryValueEx(sub_key, "UninstallString")[0]).strip()
                    except OSError:
                        uninstall_string = ""

                    try:
                        quiet_uninstall_string = str(winreg.QueryValueEx(sub_key, "QuietUninstallString")[0]).strip()
                    except OSError:
                        quiet_uninstall_string = ""

                    apps.append(
                        InstalledApp(
                            name=name,
                            publisher=publisher,
                            install_location=install_location,
                            uninstall_string=uninstall_string,
                            quiet_uninstall_string=quiet_uninstall_string,
                        )
                    )

    deduped: dict[tuple[str, str], InstalledApp] = {}
    for app in apps:
        deduped[(app.name.lower(), app.publisher.lower())] = app

    return sorted(deduped.values(), key=lambda a: (a.name.lower(), a.publisher.lower()))


def scan_services_firewall_tasks(tokens: list[str], min_confidence: int,
                                candidates: dict[tuple[str, str], Candidate]) -> None:
    try:
        output = subprocess.check_output(["sc", "query", "state=", "all"], text=True, errors="ignore")
        for block in output.split("\n\n"):
            score = score_match(block, tokens)
            if score < min_confidence:
                continue
            service_name = ""
            for line in block.splitlines():
                if line.strip().startswith("SERVICE_NAME:"):
                    service_name = line.split(":", 1)[1].strip()
                    break
            if service_name:
                add_candidate(candidates, Candidate("Service", service_name, score, "Matched service"), min_confidence, tokens)
    except Exception:
        pass

    try:
        tasks_output = subprocess.check_output(["schtasks", "/Query", "/FO", "LIST", "/V"], text=True, errors="ignore")
        for block in tasks_output.split("\n\n"):
            score = score_match(block, tokens)
            if score < min_confidence:
                continue
            task_name = ""
            for line in block.splitlines():
                if line.startswith("TaskName:"):
                    task_name = line.split(":", 1)[1].strip()
                    break
            if task_name:
                add_candidate(candidates, Candidate("ScheduledTask", task_name, score, "Matched scheduled task"), min_confidence, tokens)
    except Exception:
        pass

    try:
        fw_output = subprocess.check_output(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"], text=True, errors="ignore")
        for block in fw_output.split("\n\n"):
            score = score_match(block, tokens)
            if score < min_confidence:
                continue
            rule_name = ""
            for line in block.splitlines():
                if line.strip().lower().startswith("rule name"):
                    rule_name = line.split(":", 1)[1].strip()
                    break
            if rule_name:
                add_candidate(candidates, Candidate("FirewallRule", rule_name, score, "Matched firewall rule"), min_confidence, tokens)
    except Exception:
        pass


def delete_candidate(candidate: Candidate) -> tuple[bool, str]:
    try:
        if candidate.kind in {"Path", "StartupItem"}:
            target = Path(candidate.target)
            if not target.exists():
                return True, "Already missing"
            if not is_safe_path(str(target)):
                return False, "Blocked unsafe path"
            if target.is_file() or target.is_symlink():
                target.unlink(missing_ok=True)
            else:
                shutil.rmtree(target, ignore_errors=False)
            return True, "Removed"

        if candidate.kind == "RegistryKey":
            parsed = parse_hive_path(candidate.target)
            if not parsed:
                return False, "Invalid registry path"
            hive, sub_path = parsed
            delete_registry_tree(hive, sub_path)
            return True, "Removed"

        if candidate.kind == "RegistryValue":
            key_text, value_name = candidate.target.split("::", 1)
            parsed = parse_hive_path(key_text)
            if not parsed:
                return False, "Invalid registry value path"
            hive, sub_path = parsed
            with winreg.OpenKey(hive, sub_path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, value_name)
            return True, "Removed"

        if candidate.kind == "ScheduledTask":
            subprocess.run(["schtasks", "/Delete", "/TN", candidate.target, "/F"], check=False)
            return True, "Requested deletion"

        if candidate.kind == "Service":
            subprocess.run(["sc", "stop", candidate.target], check=False)
            subprocess.run(["sc", "delete", candidate.target], check=False)
            return True, "Requested deletion"

        if candidate.kind == "FirewallRule":
            subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={candidate.target}"], check=False)
            return True, "Requested deletion"

        return False, "Unsupported candidate kind"
    except Exception as ex:
        return False, str(ex)


class AppState:
    def __init__(self) -> None:
        self.apps = read_installed_apps()
        self.filtered_names = self._app_display_items()
        self.selected_app_display = ""
        self.selected_app: InstalledApp | None = None
        self.candidates: list[Candidate] = []
        self.status = "Ready"

    def _app_display_items(self) -> list[str]:
        items = []
        for app in self.apps:
            if app.publisher:
                items.append(f"{app.name} | {app.publisher}")
            else:
                items.append(app.name)
        return items

    def app_from_display(self, display: str) -> InstalledApp | None:
        for app in self.apps:
            entry = f"{app.name} | {app.publisher}" if app.publisher else app.name
            if entry == display:
                return app
        return None


state = AppState()


def set_status(message: str) -> None:
    state.status = message
    dpg.set_value("status_text", message)


def refresh_apps_callback() -> None:
    state.apps = read_installed_apps()
    state.filtered_names = state._app_display_items()
    dpg.configure_item("app_list", items=state.filtered_names)
    set_status(f"Loaded {len(state.apps)} installed apps")


def apply_filter_callback(sender, app_data, user_data) -> None:
    text = dpg.get_value("app_filter").strip().lower()
    all_items = state._app_display_items()
    if not text:
        filtered = all_items
    else:
        filtered = [item for item in all_items if text in item.lower()]
    state.filtered_names = filtered
    dpg.configure_item("app_list", items=filtered)


def use_selected_app_callback() -> None:
    selected = dpg.get_value("app_list")
    if not selected:
        return
    app = state.app_from_display(selected)
    if app is None:
        return
    state.selected_app = app
    dpg.set_value("input_app_name", app.name)
    dpg.set_value("input_publisher", app.publisher)
    set_status(f"Selected {app.name}. Click Run Uninstaller, then Scan Leftovers.")


def collect_scan_options() -> dict:
    return {
        "app_name": dpg.get_value("input_app_name").strip(),
        "publisher": dpg.get_value("input_publisher").strip(),
        "min_confidence": int(dpg.get_value("input_min_confidence")),
        "all_users": True,
    }


def render_results_table() -> None:
    if dpg.does_item_exist("results_table"):
        dpg.delete_item("results_table")

    with dpg.table(tag="results_table", parent="results_container", header_row=True, resizable=True,
                   policy=dpg.mvTable_SizingStretchProp, borders_innerV=True, borders_outerV=True,
                   borders_innerH=True, borders_outerH=True, row_background=True, scrollY=True, height=320):
        dpg.add_table_column(label="Select", width_fixed=True, init_width_or_weight=70)
        dpg.add_table_column(label="Type")
        dpg.add_table_column(label="Score")
        dpg.add_table_column(label="Target")
        dpg.add_table_column(label="Reason")

        for index, candidate in enumerate(state.candidates):
            with dpg.table_row():
                dpg.add_checkbox(default_value=candidate.selected, callback=toggle_candidate_callback, user_data=index)
                dpg.add_text(candidate.kind)
                dpg.add_text(str(candidate.score))
                dpg.add_text(candidate.target)
                dpg.add_text(candidate.reason)


def toggle_candidate_callback(sender, app_data, user_data) -> None:
    index = int(user_data)
    if 0 <= index < len(state.candidates):
        state.candidates[index].selected = bool(app_data)


def select_all_callback() -> None:
    for c in state.candidates:
        c.selected = True
    render_results_table()


def clear_selection_callback() -> None:
    for c in state.candidates:
        c.selected = False
    render_results_table()


def run_uninstaller_callback() -> None:
    selected_name = dpg.get_value("input_app_name").strip().lower()
    selected_publisher = dpg.get_value("input_publisher").strip().lower()

    chosen: InstalledApp | None = state.selected_app
    if chosen is None or chosen.name.lower() != selected_name:
        for app in state.apps:
            if app.name.lower() != selected_name:
                continue
            if selected_publisher and app.publisher.lower() != selected_publisher:
                continue
            chosen = app
            break

    if chosen is None:
        set_status("Select an installed app first")
        return

    cmd = chosen.quiet_uninstall_string or chosen.uninstall_string
    if not cmd:
        set_status("No uninstall command found for this app")
        return

    try:
        subprocess.Popen(["cmd", "/c", cmd])
        set_status(f"Started uninstaller for {chosen.name}")
    except Exception:
        traceback.print_exc()
        set_status("Failed to start uninstaller")


def scan_callback() -> None:
    options = collect_scan_options()
    app_name = options["app_name"]
    publisher = options["publisher"]
    if not app_name:
        set_status("Enter an application name first")
        return

    try:
        tokens = get_tokens(app_name, publisher)
        if not tokens:
            set_status("App name is too short for safe matching")
            return

        profiles = list_user_profiles(options["all_users"])
        roots = optional_roots(profiles)

        candidates: dict[tuple[str, str], Candidate] = {}
        scan_paths(tokens, roots, options["min_confidence"], candidates)
        scan_registry(tokens, options["min_confidence"], candidates)
        scan_services_firewall_tasks(tokens, options["min_confidence"], candidates)

        state.candidates = sorted(candidates.values(), key=lambda c: (-c.score, c.kind, c.target.lower()))
        render_results_table()
        set_status(f"Found {len(state.candidates)} matching candidates")
    except Exception:
        set_status("Scan failed. See console for details.")
        traceback.print_exc()


def delete_selected_callback() -> None:
    if not is_admin():
        set_status("Run as Administrator before deleting")
        return

    confirm_text = dpg.get_value("confirm_input").strip()
    if confirm_text != "DELETE":
        set_status("Type DELETE to enable removal")
        return

    selected = [c for c in state.candidates if c.selected]
    if not selected:
        set_status("No candidates selected")
        return

    removed = 0
    failed = 0

    for candidate in selected:
        ok, msg = delete_candidate(candidate)
        if ok:
            removed += 1
        else:
            failed += 1
            print(f"Failed: {candidate.kind} | {candidate.target} | {msg}")

    set_status(f"Delete finished: removed={removed}, failed={failed}")


def build_ui() -> None:
    dpg.create_context()
    dpg.create_viewport(title="SudoUninstaller", width=1280, height=860)

    if Path(APP_ICON_PATH).exists():
        try:
            dpg.set_viewport_small_icon(APP_ICON_PATH)
            dpg.set_viewport_large_icon(APP_ICON_PATH)
        except Exception:
            pass

    with dpg.window(tag="main_window", label="SudoUninstaller", width=1260, height=820):
        dpg.add_text("Simple mode: Select app -> Run uninstaller -> Scan leftovers -> Delete selected")
        dpg.add_text("Deep scan is enabled by default across common system and user locations.")
        dpg.add_separator()

        with dpg.group(horizontal=True):
            dpg.add_text("Application")
            dpg.add_input_text(tag="input_app_name", width=280, hint="Program name")
            dpg.add_text("Publisher")
            dpg.add_input_text(tag="input_publisher", width=260, hint="Optional vendor")
            dpg.add_text("Match strictness")
            dpg.add_slider_int(tag="input_min_confidence", default_value=DEFAULT_MIN_CONFIDENCE, min_value=2, max_value=25, width=180)

        with dpg.group(horizontal=True):
            dpg.add_button(label="Run Uninstaller", callback=run_uninstaller_callback, width=140)
            dpg.add_button(label="Scan Leftovers", callback=scan_callback, width=140)
            dpg.add_button(label="Select All", callback=select_all_callback, width=120)
            dpg.add_button(label="Clear Selection", callback=clear_selection_callback, width=120)
            dpg.add_input_text(tag="confirm_input", width=180, hint="Type DELETE")
            dpg.add_button(label="Delete Selected", callback=delete_selected_callback, width=150)

        dpg.add_text("Ready", tag="status_text")
        if not is_admin():
            dpg.add_text("Run as Administrator for full cleanup permissions.", color=(230, 160, 80, 255))

        dpg.add_separator()
        with dpg.group(horizontal=True):
            with dpg.child_window(width=420, height=600, border=True):
                dpg.add_text("Installed applications")
                dpg.add_input_text(tag="app_filter", hint="Filter apps", callback=apply_filter_callback)
                dpg.add_listbox(tag="app_list", items=state.filtered_names, num_items=22, width=-1)
                with dpg.group(horizontal=True):
                    dpg.add_button(label="Use Selected", callback=use_selected_app_callback)
                    dpg.add_button(label="Refresh", callback=refresh_apps_callback)

            with dpg.child_window(tag="results_container", width=-1, height=600, border=True):
                dpg.add_text("Leftover candidates")
                render_results_table()

    dpg.setup_dearpygui()
    dpg.show_viewport()
    dpg.set_primary_window("main_window", True)
    dpg.start_dearpygui()
    dpg.destroy_context()


if __name__ == "__main__":
    build_ui()
