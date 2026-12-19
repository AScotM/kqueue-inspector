# kqueue-inspector 2.0.0

A FreeBSD command-line tool for collecting kernel events and reviewing
saved journals. The collector uses Python's select.kqueue and select.kevent.
Offline analysis and filesystem snapshots also work on Linux.

Use Python 3.10 or newer. No pip packages are needed. Run commands from
the directory containing main.py. Start as a regular user.

## Try it without FreeBSD

The included synthetic journal contains two file events and one timer event.

```sh
python3 main.py --version
python3 main.py --help
python3 main.py selftest
python3 -m unittest -v
python3 main.py analyze examples/events.jsonl --strict
python3 main.py profile examples/events.jsonl --strict
python3 main.py replay examples/events.jsonl --speed 0
python3 main.py export examples/events.jsonl --output events.csv
```

The self-test reports skipped native probes on systems without kqueue.
An available probe that receives no expected event fails. The separate
unit tests simulate kernel responses and use temporary files.

## FreeBSD checklist

```sh
python3 main.py doctor
python3 main.py constants
python3 main.py selftest
python3 main.py timer --interval-ms 250 --limit 4 --duration 5s
python3 main.py generate --iterations 5
```

Check that doctor can create a queue and that timer and vnode tests pass.
The timer command should deliver four records under normal conditions.
The generate command writes to a temporary file. The kernel can coalesce
multiple writes into one notification.

To observe a file, create it before starting the monitor. Modify it from
another terminal during the 30-second capture.

```sh
touch demo.txt
python3 main.py watch demo.txt --duration 30s --jsonl capture.jsonl --summary-file summary.json
python3 main.py analyze capture.jsonl --kind vnode --strict
```

A vnode watch stays attached to the opened object. Restart the watch after
replacing the file. The watch command rejects final symlinks by default.
Use --follow-symlinks only when you intend to follow the target.

## Filesystem comparison

Keep output files outside the directory being inspected.

```sh
mkdir -p sample-tree
python3 main.py snapshot sample-tree --recursive --hash-limit 1048576 --output before.json
echo hello > sample-tree/example.txt
python3 main.py snapshot sample-tree --recursive --hash-limit 1048576 --output after.json
python3 main.py diff before.json after.json
```

The hash limit is in bytes. Zero disables hashing. The inspector hashes
eligible regular files and records symlink metadata without hashing targets.
Use matching recursion and hashing options. A diff rejects truncated scans
and scans with traversal errors. Increase --max-entries or fix permissions
and repeat both scans. Access times and absolute path prefixes are ignored.
Check hash_error fields for files that changed or became inaccessible.
Snapshots describe a live tree and are not transactional.

## Commands

| Purpose | Commands |
| --- | --- |
| Host capabilities | doctor, constants, health, limits, selftest |
| Native event capture | watch, proc, signal, timer |
| Local event exercises | benchmark, generate |
| Socket events | listen, connect, udp |
| Files and processes | snapshot, diff, path-info, process-info, fds, kqueues |
| Saved events | analyze, profile, export, replay, compare |
| Kernel parameters | sysctl, sysctl-diff |

Use python3 main.py COMMAND --help for individual options. FreeBSD
descriptor commands require procstat. The kqueues report returns a null
count and a reason if inspection fails. A measured zero requires readable
descriptor rows. The sysctl command accepts parameter names for reading.
Some host diagnostics also use ps, freebsd-version or pkg when available.

## Capture and analysis notes

- Use --duration with ms, s, m or h. Use --limit for an event budget.
  UDP limits count datagrams. One-shot timers finish after their timer count.
- Use --jsonl FILE to append a session or --jsonl - for standard output.
  Use --quiet to silence the separate console display.
- The default --capacity is 10000. Live counts cover the entire session.
  Distribution statistics use the latest retained samples. Per-source
  counters and offline analyses can grow with the number of sources or events.
- Use --kind, --severity, --source, --start-ms and --end-ms for filtering.
  Timing is relative to each session. Sequence gaps after filtering can
  reflect excluded records. Profile input should be in capture order.
- Use --strict to stop on a malformed journal record with its line number.
  Otherwise invalid records are skipped and counted on standard error.
  Empty lines, summaries and heartbeats do not contribute to event totals.
- Export writes a temporary CSV and replaces the destination after success.
  Input and output must be distinct. Shell redirection can truncate a file
  before Python starts, so use --output for file exports.
- Journals can contain paths, process metadata and network payload previews.
  Keep them private and review before sharing. TCP and UDP listeners bind
  to loopback by default. Echo is optional and best effort.

## Source and compatibility

The original CLI commands remain in main.py. The displayed application name
now matches the repository. Start with build_parser, extend_parser and
extend_diagnostics for options, KqueueEngine for polling, and validate_record
for the journal format. Add regression cases to test_main.py.

The standard command exit code is 0 for success and 2 for invalid options,
unsupported native capture or a reported command failure. Check individual
diagnostics for partial host visibility. Doctor deliberately returns 2
if it cannot create a kqueue. Selftest permits skipped native probes.

## License

GNU General Public License version 3. See LICENSE.
