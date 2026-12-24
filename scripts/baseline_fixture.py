"""Two short captures of one plant network, a day apart, for the baseline guide.

On both days the panel polls the pressure and writes the setpoint once a minute.
On the second day, in the fourth minute, a second host writes a coil and mask-writes
a register, the panel writes a burst of setpoints, and one reading leaves its range.
"""

import json

from tools.tests import captures

MINUTE = 60
DAY = 86_400
FIRST = 40  # Seconds after captures.START, which makes 22:14:00 UTC.
THRESHOLDS = dict(
    new_peer="absent",
    new_function_code="absent",
    write_rate=dict(numerator=2, denominator=1),
    process_range="outside_range",
)


def _day(start, unusual):
    plant = captures.Plant().at(start - 5).connect("panel")

    def poll(second, level):
        plant.at(second).read("panel", 200, level, function=4)

    for minute in range(5):
        strange = unusual and minute == 3
        now, level = start + MINUTE * minute, 400 + 10 * minute
        poll(now + 5, level)
        plant.at(now + 10)
        for _ in range(3 if strange else 1):
            plant.write("panel", 100, 2500)
        poll(now + 25, level)
        if strange:
            plant.connect("other", client="192.0.2.9")
            for pdu in ("050005ff00", "16006400f20025"):
                plant.exchange("other", pdu, pdu)
        poll(now + 45, 900 if strange else level)
    # The connection stays open. The capture simply ends a little after the last minute.
    poll(start + 5 * MINUTE + 5, 400)
    return plant.pcap()


def rules():
    def window(day):
        start = captures.START // captures.SECOND + FIRST + day * DAY
        return [str((start + end) * captures.SECOND) for end in (0, 5 * MINUTE)]

    return dict(
        schema="pcap-evidence.baseline-rules.v1",
        rules=[
            dict(
                id=feature,
                version=1,
                feature=feature,
                scope=dict(capture_point="plant", protocol="modbus"),
                baseline=window(0),
                held_out=window(1),
                bin_ns=MINUTE * captures.SECOND,
                denominator="covered_bins",
                threshold=threshold,
                exclusions=[],
            )
            for feature, threshold in THRESHOLDS.items()
        ],
    )


def register_map():
    model = captures.register_map(identifier="controller")
    model["maps"][0]["input"] = [captures.register("pressure", 200, "bar")]
    return model


def files():
    return {
        "modbus_baseline_day1.pcap": _day(FIRST, unusual=False),
        "modbus_baseline_day2.pcap": _day(FIRST + DAY, unusual=True),
        "modbus_baseline.map.json": (json.dumps(register_map(), indent=2) + "\n").encode(),
        "modbus_baseline.rules.json": (json.dumps(rules(), indent=2) + "\n").encode(),
    }
