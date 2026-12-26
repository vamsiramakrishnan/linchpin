"""Emit a real binary OTLP export from two in-process SDK tracers. See docs/runtime.md."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from opentelemetry.exporter.otlp.proto.common.trace_encoder import encode_spans
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from opentelemetry.trace import Link, SpanKind


def main(destination: Path):
    catalog = json.loads(Path(__file__).with_name("catalog.json").read_text())
    exporter = InMemorySpanExporter()

    def tracer(name):
        provider = TracerProvider(resource=Resource(catalog["services"][name]), sampler=ALWAYS_ON)
        provider.add_span_processor(SimpleSpanProcessor(exporter))
        return provider.get_tracer("linchpin-demo")

    shop, pricing = tracer("shop"), tracer("pricing")
    for operation in [
        {"http.request.method": "GET", "http.route": "/v1/quotes/{sku}"},
        {"rpc.system.name": "grpc", "rpc.method": "store.v1.Pricing/Quote"},
    ]:
        with (
            shop.start_as_current_span("outbound", kind=SpanKind.CLIENT),
            pricing.start_as_current_span("inbound", kind=SpanKind.SERVER, attributes=operation),
        ):
            pass

    destination_attrs = {"messaging.system": "kafka", "messaging.destination.name": "prices.changed.v1"}
    with pricing.start_as_current_span(
        "send", kind=SpanKind.PRODUCER, attributes=destination_attrs
    ) as span:
        link = Link(span.get_span_context())
    with shop.start_as_current_span(
        "process", kind=SpanKind.CONSUMER, attributes=destination_attrs, links=[link]
    ):
        pass
    spans = exporter.get_finished_spans()
    if len(spans) != 6:
        raise RuntimeError("Expected six demo spans. Check OTel SDK enablement.")
    with destination.open("xb") as stream:
        stream.write(encode_spans(spans).SerializeToString())


if __name__ == "__main__":
    main(Path(sys.argv[1]))
