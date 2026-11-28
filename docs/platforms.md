# Platforms

agent-smith runs on a laptop: macOS, sometimes Windows. Trainman therefore targets Docker
Desktop on both. Trainman's privileged parts (the watcher's rules and breaker, the DNS
forwarder, the sensor's capture) work on the network stack of the Linux VM that Docker
Desktop runs, not on macOS or Windows itself. Each platform's VM has its own kernel and
network set-up, which is why each one is tested on its own.

| Platform | What runs Docker | Status |
|---|---|---|
| macOS, Docker Desktop | Docker's own Linux VM (linuxkit kernel) | **Tested.** O0: 15 of 16 (the one failure is the `--dns` finding below). O3: 16 of 16. `tests/spike/RESULTS.md`, `RESULTS-O3.md` |
| macOS, Colima | An Ubuntu 24.04 VM with Docker Engine 29.5.2 (kernel 6.8) | **Tested.** O0: 15 of 16, the same `--dns` finding. O3: 16 of 16. `tests/spike/RESULTS-colima.md`, `RESULTS-O3-colima.md` |
| Windows, Docker Desktop | WSL 2, with Microsoft's Linux kernel | **To run.** Instructions below |
| A Linux server | Docker Engine on the host | Not a target now. The same tests run there unchanged |

## What Trainman can see on a laptop

Trainman sees what runs in Docker, and nothing that leaves straight from macOS or Windows.
That makes three agent-smith changes required on these platforms, not optional:

- **Every tool container on the run network** (PR #305 work item B4). A container on the
  host network sits outside the breaker.
- **`--dns <forwarder>` on every run container** (B5). Docker's built-in resolver is
  invisible to Trainman (O0-5), on Docker Desktop and on Docker Engine in Colima alike, and
  a name resolved through it makes the connection that follows look like a violation.
- **The HTTP worker** (milestone O2). agent-smith's `http()` calls come from the MCP server,
  which runs on the laptop itself, outside Docker. The design already says that on Docker
  Desktop, Observe is not complete without the worker.

The model connection and the client's own tools, if it has any, are also outside Docker.
The design keeps them out of scope: a client launched by the dashboard has no shell, web or
file tools of its own (FR-30).

Two more consequences of the VM:

- **The exception lane reaches little.** 'Host network' in Docker Desktop means the VM's
  network, not the laptop's. Layer-2 techniques do not reach the laptop's real network.
  Trainman still checks, records and flags every lane run.
- **Sleep, restarts and updates reset the VM.** Trainman keeps its state in Docker volumes.
  After a reset every breaker comes back closed, and the time away is an unobserved period.

## Running the tests on Windows

The two tests create their own networks and containers (labelled `trainman.spike`), add
temporary firewall rules inside Docker Desktop's VM, and remove all of it at the end. The
O3 test needs outbound HTTPS, for its server-name check against `example.com`.

1. Docker Desktop with Linux containers. Note whether it uses the WSL 2 engine (Settings,
   General: 'Use the WSL 2 based engine'); it is the default.
2. Python 3.11 or later and Git, for example `winget install Python.Python.3.12 Git.Git`.
3. In PowerShell:

   ```powershell
   git clone https://github.com/0x0pointer/Trainman.git
   cd Trainman
   python tests\spike\o0.py --tag windows     # about 15 minutes
   python tests\spike\o3.py --tag windows     # about 6 minutes
   ```

4. Send back `tests\spike\RESULTS-windows.md` and `tests\spike\RESULTS-O3-windows.md` (the
   `.json` files next to them hold the details). Each file records the engine and kernel
   version. Exit code 0 means every check passed.

The repository keeps Unix line endings on every platform (`.gitattributes`), because the
scripts run inside Linux containers.

What to look for: whether the watcher's reports arrive (O0-3, a missing kernel feature would
show there), whether the breaker cuts the run (O0-4), what Docker's resolver does on WSL 2
(O0-5), and whether the sensor captures (O3 S-1 to S-5).

## A note on Docker Engine 28 and later

Docker Engine 28 and later drops, in the raw table, traffic addressed to a container that
arrives from another Docker bridge. Docker Desktop does not add that rule; Docker Engine on
Linux (Colima, WSL distributions running their own engine) does. It only matters for the
test lab, whose targets sit on a second bridge; the tests add an exception for their lab
subnets and remove it afterwards. Real targets are reached through the host or the internet.
A target that is itself a container on another bridge is unreachable from the run network on
such an engine, with or without Trainman.
