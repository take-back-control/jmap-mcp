//! OpenTelemetry tracing layer, exported over OTLP/gRPC when
//! `OTEL_EXPORTER_OTLP_ENDPOINT` is set.
//!
//! Span attributes carry the same envelope fields as the audit log in
//! `audit.rs`: never message content, addresses or tokens.

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::tonic_types::transport::ClientTlsConfig;
use opentelemetry_otlp::{
    ExporterBuildError, SpanExporter, WithExportConfig as _, WithTonicConfig as _,
};
use opentelemetry_sdk::{Resource, trace::SdkTracerProvider};
use tracing_opentelemetry::OpenTelemetryLayer;
use tracing_subscriber::Layer;

fn build_exporter(endpoint: String) -> Result<SpanExporter, ExporterBuildError> {
    SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint)
        // Used for https:// only. The default config trusts no certificate.
        .with_tls_config(ClientTlsConfig::new().with_enabled_roots())
        .build()
}

/// The OTLP layer, or `None` when the endpoint is unset or the exporter cannot
/// be built. Tracing never blocks startup. Spans still queued when the process
/// exits are lost.
pub fn try_build_otel_layer<S>() -> Option<impl Layer<S>>
where
    S: tracing::Subscriber + for<'span> tracing_subscriber::registry::LookupSpan<'span>,
{
    let endpoint = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok()?;

    let resource = Resource::builder()
        .with_service_name("jmap-mcp")
        .with_attribute(opentelemetry::KeyValue::new(
            "service.version",
            env!("CARGO_PKG_VERSION"),
        ))
        .build();

    let exporter = match build_exporter(endpoint) {
        Ok(e) => e,
        Err(err) => {
            // tracing isn't set up yet so use eprintln — this only fires
            // at startup before the subscriber is installed.
            eprintln!("jmap-mcp: OTLP exporter init failed: {err}; disabling OTel tracing");
            return None;
        }
    };

    let provider = SdkTracerProvider::builder()
        .with_resource(resource)
        .with_batch_exporter(exporter)
        .build();

    opentelemetry::global::set_tracer_provider(provider.clone());

    let tracer = provider.tracer("jmap-mcp");
    Some(OpenTelemetryLayer::new(tracer))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn http_and_https_collectors_are_accepted() {
        for endpoint in ["http://otel.example:4317", "https://otel.example:4317"] {
            let exporter = super::build_exporter(endpoint.to_owned());
            assert!(exporter.is_ok(), "{endpoint}: {:?}", exporter.err());
        }
    }
}
