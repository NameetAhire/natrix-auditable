// ═══════════════════════════════════════════════════════════════════════════════
// NETGUARD ENTERPRISE SOC — ASYNCHRONOUS LLM ANALYST ASSISTANT (llm_assistant.js)
// Shifted OUT of the critical packet detection path into an asynchronous worker.
// Focuses on high-value human assistance: alert explanation, MITRE ATT&CK mapping,
// incident summarization, and strategic playbook generation.
// ═══════════════════════════════════════════════════════════════════════════════

const eventBus = require('./event_bus');
const aiEngine = require('./ai_engine');

class LLMAnalystAssistant {
  constructor() {
    this.mitreMapping = {
      'SQL Injection': { techniqueId: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' },
      'Cross-Site Scripting (XSS)': { techniqueId: 'T1059.007', name: 'JavaScript Execution', tactic: 'Execution' },
      'Path Traversal': { techniqueId: 'T1083', name: 'File and Directory Discovery', tactic: 'Discovery' },
      'Reconnaissance': { techniqueId: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance' },
      'Brute Force': { techniqueId: 'T1110', name: 'Credential Stuffing / Brute Force', tactic: 'Credential Access' }
    };

    // Listen asynchronously to security alerts from event bus
    eventBus.subscribe('soc:alerts', this.handleAlert.bind(this));
  }

  async handleAlert(alert) {
    // Run asynchronously without blocking
    setImmediate(async () => {
      try {
        console.log(`[LLM Assistant] Processing incident explanation for alert ${alert.eventId} (${alert.threatType})...`);
        const explanation = await this.generateIncidentExplanation(alert);
        console.log(`[LLM Assistant] Threat Analysis Completed by ${explanation.provider || 'Gemini AI'} (${explanation.model || 'gemini-1.5-flash'}) in ${explanation.latencyMs || 0}ms`);
        
        // Broadcast enriched LLM analysis back to event bus
        eventBus.emit('soc:llm_analysis', {
          eventId: alert.eventId,
          threatType: alert.threatType,
          mitre: this.mitreMapping[alert.threatType] || { techniqueId: 'T1000', name: 'Unknown Technique', tactic: 'General' },
          explanation: explanation.reasoning || explanation,
          provider: explanation.provider,
          model: explanation.model,
          recommendedPlaybook: explanation.recommendation || 'Deploy dynamic WAF rule and enable rate-limiting.',
          timestamp: new Date().toISOString()
        });


      } catch (e) {
        console.error('[LLM Assistant] Error generating incident explanation:', e.message);
      }
    });
  }

  async generateIncidentExplanation(alert) {
    // Delegates to multi-provider AI engine (OpenAI, Gemini, Groq, or deterministic neural reasoner)
    const telemetryData = {
      path: alert.path,
      payload: alert.payload,
      vector: alert.threatType,
      userAgent: alert.userAgent,
      sourceIp: alert.sourceIp,
      confidence: alert.confidence
    };

    return await aiEngine.runThreatIntelligenceAI(telemetryData);
  }
}

const llmAssistant = new LLMAnalystAssistant();
module.exports = llmAssistant;
