"""Interactive entry point for NetHawk.

Run `nethawk`: it asks for the targets, confirms you are authorized to scan
them, asks which ports, then scans and reports. Flags can pre-answer the
prompts for automation.
"""

from __future__ import annotations

import argparse
import sys

from rich.console import Console

from . import __version__
from .targets import parse_hosts, parse_ports, TOP_PORTS
from .scanner import Scanner
from .report import print_terminal, write_reports

console = Console()
ACCENT = "#a855f7"
BANNER = r"""
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⠴⠒⠋⠉⠉⠉⠉⠉⠙⠒⠦⣄⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡠⠊⠁⠀⠀⠀⣀⣀⣠⠤⠤⠤⠤⠤⣄⠙⢦⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣸⡥⠴⠒⠊⠉⠉⠀⠀⠀⠀⠀⠀⠀⠀⠈⢧⠀⢳⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⡟⠀⡀⠀⠀⠀⠀⠀⠀⢀⣠⣶⣿⣷⣤⣀⠈⡆⠘⡆⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢷⣸⣿⣿⣶⣤⡀⠀⣴⣿⡟⢉⠀⠀⠀⠉⠀⢸⡀⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⠁⠀⢀⣩⡛⢿⠉⡍⠛⣷⣾⣿⣷⢤⠴⠷⢄⣇⣿⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⡧⢰⣿⣿⣿⠇⠀⣷⠀⠉⠉⠉⠉⠀⠀⠀⠸⢿⠥⢿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⡇⠀⠀⠀⠀⠀⠀⣿⡇⠀⠀⠀⠀⠀⠀⢀⠀⢹⣦⡼⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢧⠀⠀⢀⡀⢠⡀⢛⣁⣬⠆⠉⠉⣱⡿⡍⠀⢸⠛⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⣇⢺⣧⣀⣈⣿⣿⣿⣷⣤⣴⣶⡿⣻⠁⠀⣼⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠸⡎⢿⠛⠛⠛⣿⣾⣏⣩⠍⠀⡸⠃⠀⣰⡧⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⢮⡳⡌⠉⠻⣿⡿⠀⠀⠼⠁⢠⠞⡟⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣿⢄⠀⠀⣿⣿⠀⠀⢀⡜⠁⠚⠀⣇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⡞⠈⠻⣗⠦⠽⠿⠤⠞⠁⠀⠀⠀⠀⣿⢷⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣤⠞⠁⣇⠀⠀⠈⠳⢄⡀⠀⠀⠀⠀⠀⠀⢀⡟⢸⣦⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⢀⣀⡠⠤⠖⠒⠋⠉⡇⠀⠀⢹⡀⠀⠀⠀⠀⠙⠲⢤⡀⠀⢀⡴⠋⠀⢀⡇⠉⠲⣄⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⣠⠤⠒⠋⠉⠀⠀⠀⠀⠀⠀⢰⣧⠀⠀⠈⣧⠀⠀⠀⠀⠀⠀⠀⡹⠓⠋⠲⡄⠀⠈⣧⠀⠀⠸⡍⠙⠲⠤⣄⣀⠀⠀⠀⠀⠀
⡞⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⡿⠀⠀⠀⢻⡳⣄⠀⠀⠀⣠⠞⠀⠀⠀⠀⠘⣆⠀⣾⡄⠀⠀⠹⡄⠀⠀⠀⠈⠉⠒⢤⡀⠀
⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠠⡇⠀⠀⠀⠈⣇⠈⢣⡀⣰⢳⡀⠀⠀⠀⢀⡞⠉⠶⠁⢧⠀⠀⠀⢱⡀⠀⠀⠀⠀⠀⠀⢧⠀
⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣇⠀⠀⠀⠀⢸⡀⠀⠙⠇⠀⢹⠒⠒⠒⢯⠀⠀⠀⠀⢸⡀⠀⠀⢀⡇⠀⠀⠀⠀⠀⠀⠘⣆
⠇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠂⠀⠀⠸⠇⠀⠀⠀⠀⠟⠀⠀⠀⠈⠧⠀⠀⠀⠘⠇⠀⠀⠉⠀⠀⠀⠀⠀⠀⠀⠀⠻
⠀⠀⠀⠁⠁⠀⠁⠀⠀⠀⠀⠈⠀⠀⠀⠈⠉⠉⠋⠉⠉⠉⠉⠁⠉⠉⠀⠉⠈⠁⠉⠉⠛⠛⠋⠉⠉⠉⠉⠉⠉⠉⠉⠀⠈⠀⠀
"""

AUTH_NOTICE = ("NetHawk sends connection probes to the hosts you specify. "
               "Scanning networks you do not own or lack permission to test may "
               "be illegal. Only scan targets you are authorized to assess.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="nethawk",
                                description="Interactive network recon scanner.")
    p.add_argument("--target", help="Host / CIDR / comma list (skips the prompt).")
    p.add_argument("--ports", help="Port spec: top|all|1-1024|22,80 (skips the prompt).")
    p.add_argument("--timeout", type=float, default=1.5, help="Per-probe timeout (s).")
    p.add_argument("--concurrency", type=int, default=300, help="Max simultaneous probes.")
    p.add_argument("--no-banners", action="store_true", help="Skip banner grabbing.")
    p.add_argument("--no-discovery", action="store_true",
                   help="Scan every host's ports without a liveness pre-check.")
    p.add_argument("--i-am-authorized", action="store_true",
                   help="Skip the authorization prompt (automation).")
    p.add_argument("--out", default="nethawk-report", help="Report output directory.")
    p.add_argument("--version", action="version", version=f"NetHawk {__version__}")
    return p


def ask_targets(default: str | None) -> str:
    suffix = f" [{default}]" if default else ""
    ans = console.input(f"[{ACCENT}]Targets{suffix}[/] "
                        "(host, 10.0.0.0/24, or comma list): ").strip()
    return ans or (default or "")


def ask_authorized(hosts: list[str], assumed: bool) -> bool:
    if assumed:
        console.print("[dim]Authorization asserted via --i-am-authorized.[/]")
        return True
    sample = ", ".join(hosts[:3]) + (" ..." if len(hosts) > 3 else "")
    console.print(f"[yellow]{AUTH_NOTICE}[/]")
    ans = console.input(f"Confirm you are authorized to scan {len(hosts)} host(s) "
                        f"({sample}). Type 'yes': ").strip().lower()
    return ans in ("yes", "y")


def ask_ports(default: str | None) -> str:
    if default:
        return default
    ans = console.input(f"Ports [bold]top[/] "
                        "(top | all | 1-1024 | 22,80,443): ").strip()
    return ans or "top"


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console.print(f"[bold {ACCENT}]{BANNER}[/]")
    console.print(f"[{ACCENT}]  NetHawk · network recon scanner · by 0xKroveth[/]")
    console.print("[dim]  https://github.com/0xKroveth[/]\n")

    try:
        target_spec = args.target or ask_targets(None)
        if not target_spec:
            console.print("[red]No targets provided. Aborting.[/]")
            return 2
        hosts = parse_hosts(target_spec)
    except ValueError as e:
        console.print(f"[red]Invalid targets: {e}[/]")
        return 2
    except (EOFError, KeyboardInterrupt):
        console.print("\n[dim]Aborted.[/]")
        return 1

    if not ask_authorized(hosts, args.i_am_authorized):
        console.print("[red]Authorization not confirmed. Aborting.[/]")
        return 1

    try:
        ports = parse_ports(ask_ports(args.ports))
    except ValueError as e:
        console.print(f"[red]Invalid ports: {e}[/]")
        return 2

    if len(ports) > 2000:
        console.print(f"[yellow]Scanning {len(ports)} ports per host "
                      f"across {len(hosts)} host(s) may take a while.[/]")

    scanner = Scanner(ports, timeout=args.timeout, concurrency=args.concurrency,
                      grab_banners=not args.no_banners,
                      discovery=not args.no_discovery)

    console.print(f"\n[{ACCENT}]  scanning {len(hosts)} host(s), "
                  f"{len(ports)} ports each ...[/]")
    with console.status("working", spinner="dots"):
        result = scanner.scan(hosts, progress=lambda m: console.log(f"[dim]{m}[/]"))

    console.print()
    print_terminal(result, console)
    for path in write_reports(result, args.out):
        console.print(f"[dim]Report written: {path}[/]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
