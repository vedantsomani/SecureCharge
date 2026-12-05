# Measured research results

Hardware class: **raspberry-pi**. Board: Raspberry Pi 4 Model B Rev 1.4.
Python 3.13.5; Linux-6.18.65+rpt-rpi-v8-aarch64-with-glibc2.41. Measurement time: 2026-12-02T20:42:16.224771+00:00.

500 observations per configuration; seed 18. Pipeline storage: SQLite WAL file.
Start request median **6.936 ms**, p95 **10.301 ms**. Stop is outside this timer.
Envelope adds **282 bytes** for this start message.
Python allocation peak for an additional start+stop: 12177 bytes (not RSS/firmware RAM).

All four unkeyed checksum baselines permit recomputation forgery. The collision
substitution uses an unchanged pinned MD5 of decoded MVR-128 records. Both OCPP
messages validate; their JSON digests are different. The SC2 tag rejects substitution.
Actual localhost WebSockets return standard OCPP responses; retry creates one bill.

No Pi hardware measurements are claimed unless board_model identifies a Pi.
This is a single-host experiment, not a deployment-scale or universal security proof.
See raw CSV files and results.json for methods, distributions and scope.
