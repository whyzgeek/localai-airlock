import asyncio
import json

from airlock.ledger import Ledger
from airlock.scan import Hit, Source


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def hit(key="k1", rule="alpha", value="FAKE-ALPHA-SECRET-1234", on_timeout="mask", before="b"):
    return Hit(key, rule, value, on_timeout, Source("user", None, None, 0, before, "a"), ("messages", 0, "content"), 0, 1)


def make(timeout=300):
    clock = Clock()
    return Ledger(timeout_seconds=timeout, clock=clock), clock


def test_one_decision_releases_all_held_requests():
    async def main():
        ledger, _ = make()
        assert ledger.observe("s1", "main", [hit()]) == ["k1"]
        assert ledger.observe("s1", "subagent", [hit()]) == ["k1"]
        first = asyncio.create_task(ledger.wait("s1", ["k1"]))
        second = asyncio.create_task(ledger.wait("s1", ["k1"]))
        await asyncio.sleep(0.01)
        assert ledger.held("s1") == 2
        assert ledger.decide("s1", {"k1": "allow"}) == 1
        results = await asyncio.wait_for(asyncio.gather(first, second), 2)
        assert results == [{"k1": "allow"}, {"k1": "allow"}]
        assert ledger.held("s1") == 0
        assert sorted(ledger.snapshot("s1")["findings"][0]["agents"]) == ["main", "subagent"]
    asyncio.run(main())


def test_decided_key_not_pending_again():
    async def main():
        ledger, _ = make()
        ledger.observe("s1", "main", [hit()])
        ledger.decide("s1", {"k1": "mask"})
        assert ledger.observe("s1", "main", [hit()]) == []
        assert await ledger.wait("s1", ["k1"]) == {"k1": "mask"}
    asyncio.run(main())


def test_timeout_applies_rule_action():
    async def main():
        ledger, clock = make(timeout=300)
        ledger.observe("s1", "main", [hit(on_timeout="block")])
        clock.now += 301
        assert await asyncio.wait_for(ledger.wait("s1", ["k1"]), 2) == {"k1": "block"}
        finding = ledger.snapshot("s1")["findings"][0]
        assert finding["decision"] == "block"
        assert finding["decided_by"] == "timeout"
    asyncio.run(main())


def test_timeout_wakes_running_waiter():
    async def main():
        ledger, clock = make(timeout=300)
        ledger.observe("s1", "main", [hit(on_timeout="allow")])
        task = asyncio.create_task(ledger.wait("s1", ["k1"]))
        await asyncio.sleep(0.01)
        clock.now += 301
        assert await asyncio.wait_for(task, 3) == {"k1": "allow"}
    asyncio.run(main())


def test_decision_survives_cancelled_waiter():
    async def main():
        ledger, _ = make()
        ledger.observe("s1", "main", [hit()])
        task = asyncio.create_task(ledger.wait("s1", ["k1"]))
        await asyncio.sleep(0.01)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        assert ledger.held("s1") == 0
        assert ledger.snapshot("s1")["findings"][0]["decision"] is None
        ledger.decide("s1", {"k1": "mask"})
        assert ledger.observe("s1", "main", [hit()]) == []
    asyncio.run(main())


def test_sessions_isolated():
    async def main():
        ledger, _ = make()
        ledger.observe("A", "main", [hit()])
        ledger.observe("B", "main", [hit()])
        ledger.decide("A", {"k1": "allow"})
        assert ledger.observe("B", "main", [hit()]) == ["k1"]
    asyncio.run(main())


def test_sources_capped():
    async def main():
        ledger, _ = make()
        hits = [hit(before=f"ctx{i}") for i in range(500)]
        ledger.observe("s1", "main", hits)
        finding = ledger.snapshot("s1")["findings"][0]
        assert finding["hits"] == 500
        assert len(finding["sources"]) == 20
    asyncio.run(main())


def test_idle_session_expires():
    async def main():
        ledger, clock = make()
        ledger.observe("s1", "main", [hit()])
        clock.now += 43201
        assert ledger.snapshot()["sessions"] == []
        assert ledger.snapshot("s1") is None
    asyncio.run(main())


def test_decide_all_only_pending_and_change_allowed():
    async def main():
        ledger, _ = make()
        ledger.observe("s1", "main", [hit("k1"), hit("k2", value="FAKE-2")])
        ledger.decide("s1", {"k1": "allow"})
        assert ledger.decide_all("s1", "mask") == 1
        assert ledger.decide("s1", {"k1": "block"}) == 1
        decisions = {f["key"]: f["decision"] for f in ledger.snapshot("s1")["findings"]}
        assert decisions == {"k1": "block", "k2": "mask"}
    asyncio.run(main())


def test_invalid_decisions_ignored():
    async def main():
        ledger, _ = make()
        ledger.observe("s1", "main", [hit()])
        assert ledger.decide("s1", {"k1": "approve", "nope": "mask"}) == 0
        assert ledger.decide("missing", {"k1": "mask"}) == 0
        assert ledger.decide_all("s1", "later") == 0
    asyncio.run(main())


def test_decide_from_other_thread_wakes_waiter():
    async def main():
        ledger, _ = make()
        ledger.observe("s1", "main", [hit()])
        task = asyncio.create_task(ledger.wait("s1", ["k1"]))
        await asyncio.sleep(0.01)
        await asyncio.to_thread(ledger.decide, "s1", {"k1": "mask"})
        assert await asyncio.wait_for(task, 2) == {"k1": "mask"}
    asyncio.run(main())


def test_snapshot_is_json_safe_with_full_value():
    async def main():
        ledger, _ = make()
        ledger.observe("s1", "main", [hit()])
        summary = ledger.snapshot()["sessions"][0]
        assert summary["session"] == "s1" and summary["pending"] == 1 and summary["held"] == 0
        detail = json.loads(json.dumps(ledger.snapshot("s1")))
        finding = detail["findings"][0]
        assert finding["value"] == "FAKE-ALPHA-SECRET-1234"
        assert finding["on_timeout"] == "mask"
        assert 0 < finding["seconds_left"] <= 300
        assert finding["sources"][0]["kind"] == "user"
    asyncio.run(main())
