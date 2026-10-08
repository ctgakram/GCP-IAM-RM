"""Pub/Sub (emulator) -> push -> analyzer (real HTTP) -> Firestore (emulator).

Exercises the same path as the lab deployment, minus OIDC authentication, which the
emulator does not perform.
"""

from analyzer.dedup import FirestoreProcessedEventStore
from analyzer.main import app, get_processor
from analyzer.processor import EventProcessor
from analyzer.sinks import InMemoryEventSink
from synthetic.scenarios import ScenarioContext, generate
from tests.integration.conftest import PROJECT, wait_until


def test_events_flow_through_push_with_dedup(
    firestore_emulator, pubsub_emulator, running_app, unique
):
    from google.cloud import firestore, pubsub_v1

    sink = InMemoryEventSink()
    store = FirestoreProcessedEventStore(PROJECT, "(default)")
    app.dependency_overrides[get_processor] = lambda: EventProcessor(store, [sink])
    try:
        base_url = running_app(app)

        publisher = pubsub_v1.PublisherClient()
        subscriber = pubsub_v1.SubscriberClient()
        topic = publisher.topic_path(PROJECT, f"events-{unique}")
        subscription = subscriber.subscription_path(PROJECT, f"analyzer-{unique}")
        publisher.create_topic(name=topic)
        subscriber.create_subscription(
            request={
                "name": subscription,
                "topic": topic,
                "push_config": {"push_endpoint": f"{base_url}/"},
                "ack_deadline_seconds": 10,
            }
        )

        ctx = ScenarioContext(project_id=PROJECT)
        owner = generate("owner_grant", ctx)
        bucket = generate("public_bucket", ctx)
        for event in (owner, owner, bucket):  # owner is published twice
            publisher.publish(topic, event.model_dump_json().encode()).result(timeout=10)

        assert wait_until(lambda: len(sink.rows) >= 2), f"only {len(sink.rows)} rows arrived"
        # give the duplicate time to arrive and be rejected as such
        wait_until(lambda: False, timeout=3)

        assert sorted(r["event_id"] for r in sink.rows) == sorted([owner.event_id, bucket.event_id])

        docs = firestore.Client(project=PROJECT).collection("processed_events")
        for event in (owner, bucket):
            assert docs.document(event.event_id).get().to_dict()["status"] == "DONE"
    finally:
        app.dependency_overrides.clear()
