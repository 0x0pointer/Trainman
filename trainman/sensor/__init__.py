"""The passive sensor of the Observe profile (design: 'Passive sensor', milestone O3).

One Suricata process per run bridge reads a copy of the run's traffic and writes TLS
server names, cleartext HTTP metadata and flow sizes, plus its own capture counters. It
runs as its own user with the capture capability only: it holds no network admin, cannot
change rules and cannot reach Trainman's state. The control daemon reads what it writes.

* :mod:`.config` renders one run's Suricata configuration and capture filter.
* :mod:`.eve` parses Suricata's EVE JSON lines into plain events.
* :mod:`.daemon` is the supervisor in the sensor container (``trainman serve-sensor``).
* :mod:`.link` is the control daemon's side: what to watch, and reading the output.

The Enforce profile's inline sensor (NFQUEUE) is not built (delivery track B).
"""
