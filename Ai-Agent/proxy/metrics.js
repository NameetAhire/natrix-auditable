// ═══════════════════════════════════════════════════════════════════════════════
// PROMETHEUS OBSERVABILITY METRICS EXPORTER (metrics.js)
// Exports real-time platform metrics for Grafana / Prometheus monitoring.
// ═══════════════════════════════════════════════════════════════════════════════

class SOCMetricsExporter {
  constructor() {
    this.counters = {
      totalRequests: 0,
      blockedRequests: 0,
      mlInferenceCount: 0,
      llmAnalystAssists: 0,
      zeroTrustVerifications: 0
    };

    this.latencies = [];
    this.featureLatencies = [];
    this.featureVectorSizes = [];
    this.featureExtractionCount = 0;
  }

  recordRequest(latencyMs, isBlocked = false) {
    this.counters.totalRequests++;
    if (isBlocked) this.counters.blockedRequests++;
    this.latencies.push(latencyMs);
    if (this.latencies.length > 500) this.latencies.shift();
  }

  getRequestAvg() {
    if (this.latencies.length === 0) return 0;
    const total = this.latencies.reduce((sum, value) => sum + value, 0);
    return Number((total / this.latencies.length).toFixed(1));
  }

  recordFeatureExtraction(latencyMs, vectorSize = 16) {
    this.featureExtractionCount++;
    this.featureLatencies.push(latencyMs);
    if (this.featureLatencies.length > 500) this.featureLatencies.shift();
    this.featureVectorSizes.push(vectorSize);
    if (this.featureVectorSizes.length > 500) this.featureVectorSizes.shift();
  }

  getFeatureP95() {
    if (this.featureLatencies.length === 0) return 0;
    const sorted = [...this.featureLatencies].sort((a, b) => a - b);
    const index = Math.min(sorted.length - 1, Math.ceil(0.95 * sorted.length) - 1);
    return sorted[index];
  }

  getFeatureAvg() {
    if (this.featureLatencies.length === 0) return 0;
    return this.featureLatencies.reduce((a, b) => a + b, 0) / this.featureLatencies.length;
  }

  recordMLInference() {
    this.counters.mlInferenceCount++;
  }

  recordLLMAssist() {
    this.counters.llmAnalystAssists++;
  }

  recordZeroTrustCheck() {
    this.counters.zeroTrustVerifications++;
  }

  getPrometheusFormat() {
    const avgLatency = this.latencies.length > 0 
      ? (this.latencies.reduce((a, b) => a + b, 0) / this.latencies.length).toFixed(2)
      : 0;
    const vectorSize = this.featureVectorSizes.length > 0
      ? this.featureVectorSizes[this.featureVectorSizes.length - 1]
      : 0;

    return `# HELP soc_requests_total Total HTTP requests ingested by proxy
# TYPE soc_requests_total counter
soc_requests_total ${this.counters.totalRequests}

# HELP soc_requests_blocked_total Total requests blocked by autonomous SOC
# TYPE soc_requests_blocked_total counter
soc_requests_blocked_total ${this.counters.blockedRequests}

# HELP soc_ml_inferences_total Total ML model inferences performed
# TYPE soc_ml_inferences_total counter
soc_ml_inferences_total ${this.counters.mlInferenceCount}

# HELP soc_llm_assists_total Total asynchronous LLM analyst explanations generated
# TYPE soc_llm_assists_total counter
soc_llm_assists_total ${this.counters.llmAnalystAssists}

# HELP soc_zero_trust_verifications_total Total Zero Trust service authentication checks
# TYPE soc_zero_trust_verifications_total counter
soc_zero_trust_verifications_total ${this.counters.zeroTrustVerifications}

# HELP soc_avg_latency_milliseconds Average proxy forwarding latency
# TYPE soc_avg_latency_milliseconds gauge
soc_avg_latency_milliseconds ${avgLatency}

# HELP soc_feature_extractions_total Total local 22-D feature extractions
# TYPE soc_feature_extractions_total counter
soc_feature_extractions_total ${this.featureExtractionCount}

# HELP soc_feature_vector_size Active feature vector dimensionality
# TYPE soc_feature_vector_size gauge
soc_feature_vector_size ${vectorSize}

# HELP soc_feature_extraction_avg_milliseconds Average inline feature extraction latency
# TYPE soc_feature_extraction_avg_milliseconds gauge
soc_feature_extraction_avg_milliseconds ${this.getFeatureAvg().toFixed(4)}

# HELP soc_feature_extraction_p95_milliseconds Rolling p95 inline feature extraction latency
# TYPE soc_feature_extraction_p95_milliseconds gauge
soc_feature_extraction_p95_milliseconds ${this.getFeatureP95().toFixed(4)}
`;
  }
}

const metricsExporter = new SOCMetricsExporter();
module.exports = metricsExporter;
