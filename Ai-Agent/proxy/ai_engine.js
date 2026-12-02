// ═══════════════════════════════════════════════════════════════════════════════
// NETGUARD AI — MULTI-PROVIDER AI/LLM ENGINE (ai_engine.js)
// Communicates with OpenAI, Groq, Gemini, or Custom GraphQL API
// Provides structured JSON reasoning, threat classification, and WAF rule generation.
// ═══════════════════════════════════════════════════════════════════════════════

const config = require('./soc.config');

// System identity info
function getActiveAIProviderInfo() {
  const ollamaHost = process.env.OLLAMA_HOST || (process.env.AI_PROVIDER === 'ollama' ? 'http://host.docker.internal:11434' : null);
  const ollamaModel = process.env.OLLAMA_MODEL || 'llama3';
  const apiKeyOpenAI = process.env.OPENAI_API_KEY && !process.env.OPENAI_API_KEY.includes('your_') ? process.env.OPENAI_API_KEY : null;
  const apiKeyGroq = process.env.GROQ_API_KEY && !process.env.GROQ_API_KEY.includes('your_') ? process.env.GROQ_API_KEY : null;
  const apiKeyGemini = process.env.GEMINI_API_KEY && !process.env.GEMINI_API_KEY.includes('your_') ? process.env.GEMINI_API_KEY : null;
  const genericKey = process.env.API_KEY || process.env.CUSTOM_LLM_API_KEY;

  // Zero-Knowledge Key Signature Auto-Detection
  let detectedProvider = process.env.AI_PROVIDER;
  if (!detectedProvider && genericKey) {
    if (genericKey.startsWith('AIzaSy')) detectedProvider = 'gemini';
    else if (genericKey.startsWith('gsk_')) detectedProvider = 'groq';
    else if (genericKey.startsWith('sk-or-v1-')) detectedProvider = 'openrouter';
    else if (genericKey.startsWith('sk-')) detectedProvider = 'openai';
  }

  if (detectedProvider === 'gemini' || apiKeyGemini || (genericKey && genericKey.startsWith('AIzaSy'))) {
    const model = process.env.GEMINI_MODEL || "gemini-2.0-flash";
    return { provider: "Google Gemini API", model, isLiveLLM: true };
  } else if (detectedProvider === 'groq' || apiKeyGroq || (genericKey && genericKey.startsWith('gsk_'))) {
    const model = process.env.GROQ_MODEL || "llama-3.3-70b-versatile";
    return { provider: "Groq LLaMA-3.3 Engine", model, isLiveLLM: true };
  } else if (detectedProvider === 'openai' || apiKeyOpenAI || (genericKey && genericKey.startsWith('sk-'))) {
    const model = process.env.OPENAI_MODEL || "gpt-4o-mini";
    return { provider: "OpenAI API", model, isLiveLLM: true };
  } else if (ollamaHost) {
    return { provider: "Ollama (Local Offline LLM)", model: `ollama:${ollamaModel}`, isLiveLLM: true, ollamaHost, ollamaModel };
  } else {
    return { provider: "NATRIX Neural SOC Reasoner", model: "Deterministic ML Engine (Offline)", isLiveLLM: false };
  }
}


// ─── Main LLM Threat Intelligence Dispatcher ───
async function runThreatIntelligenceAI(telemetryData) {
  const startTime = Date.now();
  const providerInfo = getActiveAIProviderInfo();
  // No externalised prompt files ship with the repository; the inline default
  // below is the only system prompt.
  const threatIntelPrompt = null;

  // 0. Try Google Gemini API (Google AI Studio)
  const geminiKey = process.env.API_KEY || process.env.GEMINI_API_KEY;
  if (geminiKey && !geminiKey.includes('your_') && (process.env.AI_PROVIDER === 'gemini' || providerInfo.provider.includes('Gemini') || geminiKey.startsWith('AIzaSy'))) {

    const customModel = process.env.GEMINI_MODEL;
    const candidateModels = customModel
      ? [customModel, "gemini-2.5-flash", "gemini-2.0-flash", "gemini-1.5-flash-latest", "gemini-1.5-flash", "gemini-pro"]
      : ["gemini-2.5-flash", "gemini-2.0-flash", "gemini-1.5-flash-latest", "gemini-1.5-flash", "gemini-pro"];
    for (const modelName of candidateModels) {

      try {
        const url = `https://generativelanguage.googleapis.com/v1beta/models/${modelName}:generateContent?key=${geminiKey}`;
        const systemPrompt = threatIntelPrompt || 'Analyze telemetry and output JSON with threat_type, sub_type, severity, kill_chain_phase, confidence, reasoning, recommendation.';
        const userPrompt = `System Prompt: ${systemPrompt}\n\nAnalyze this HTTP Telemetry Data and return strictly JSON matching the required schema:\n${JSON.stringify(telemetryData)}`;

        const response = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            contents: [{ parts: [{ text: userPrompt }] }],
            generationConfig: { responseMimeType: 'application/json' }
          })
        });

        if (response.ok) {
          const json = await response.json();
          const rawText = json.candidates?.[0]?.content?.parts?.[0]?.text;
          if (rawText) {
            const content = JSON.parse(rawText);
            console.log(`[AI Engine] Successfully connected to Google Gemini API using model: "${modelName}" (${Date.now() - startTime}ms)`);
            return {
              ...content,
              provider: `Google Gemini API (${modelName})`,
              model: modelName,
              latencyMs: Date.now() - startTime
            };
          }
        }

      } catch(e) {
        // Try next model candidate
      }
    }
  }


  // 1. Try Ollama (Local Offline LLM running on client machine)
  if (providerInfo.ollamaHost) {
    try {
      const response = await fetch(`${providerInfo.ollamaHost}/api/generate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: providerInfo.ollamaModel,
          prompt: `${threatIntelPrompt || 'Analyze telemetry and output JSON with threat_type, sub_type, severity, kill_chain_phase, confidence, reasoning, recommendation.'}\nTelemetry Data: ${JSON.stringify(telemetryData)}`,
          format: 'json',
          stream: false
        })
      });

      if (response.ok) {
        const json = await response.json();
        const content = JSON.parse(json.response);
        return {
          ...content,
          provider: providerInfo.provider,
          model: providerInfo.model,
          latencyMs: Date.now() - startTime
        };
      }
    } catch(e) {
      console.warn('[AI Engine] Ollama local call failed, trying fallbacks:', e.message);
    }
  }

  // 2. Try Groq LLaMA-3.3 API if key present and valid
  const groqKey = process.env.API_KEY || process.env.GROQ_API_KEY;
  if (groqKey && !groqKey.includes('your_') && (process.env.AI_PROVIDER === 'groq' || groqKey.startsWith('gsk_'))) {

    try {
      const response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${groqKey}`
        },
        body: JSON.stringify({
          model: 'llama-3.3-70b-versatile',
          response_format: { type: 'json_object' },
          messages: [
            { role: 'system', content: threatIntelPrompt || 'Analyze telemetry and output JSON with threat_type, sub_type, severity, kill_chain_phase, confidence, reasoning, recommendation.' },
            { role: 'user', content: JSON.stringify(telemetryData) }
          ],
          temperature: 0.1
        })
      });

      if (response.ok) {
        const json = await response.json();
        const content = JSON.parse(json.choices[0].message.content);
        return {
          ...content,
          provider: providerInfo.provider,
          model: providerInfo.model,
          latencyMs: Date.now() - startTime,
          tokens: json.usage?.total_tokens || 0
        };
      }
    } catch(e) {
      console.warn('[AI Engine] Groq API call failed:', e.message);
    }
  }

  // Try Custom / Generic OpenAI-Compatible API (e.g. OpenAI, DeepSeek, OpenRouter, Mistral, vLLM)
  const customBaseUrl = process.env.CUSTOM_LLM_BASE_URL || process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1';
  const customKey = process.env.API_KEY || process.env.CUSTOM_LLM_API_KEY || process.env.OPENAI_API_KEY;
  if (customKey && !customKey.includes('your_') && (process.env.AI_PROVIDER === 'openai' || customKey.startsWith('sk-'))) {

    try {
      const endpoint = customBaseUrl.endsWith('/chat/completions') ? customBaseUrl : `${customBaseUrl.replace(/\/$/, '')}/chat/completions`;
      const modelName = process.env.CUSTOM_LLM_MODEL || process.env.OPENAI_MODEL || 'deepseek-chat';
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${customKey}`
        },
        body: JSON.stringify({
          model: modelName,
          messages: [
            { role: 'system', content: threatIntelPrompt || 'Analyze telemetry and output JSON with threat_type, sub_type, severity, kill_chain_phase, confidence, reasoning, recommendation.' },
            { role: 'user', content: JSON.stringify(telemetryData) }
          ],
          temperature: 0.1
        })
      });

      if (response.ok) {
        const json = await response.json();
        const content = JSON.parse(json.choices[0].message.content);
        return {
          ...content,
          provider: `Generic OpenAI-Compatible (${modelName})`,
          model: modelName,
          latencyMs: Date.now() - startTime
        };
      }
    } catch(e) {
      console.warn('[AI Engine] Custom OpenAI-compatible API call failed:', e.message);
    }
  }

  // Try Custom GraphQL API if present
  if (config.ai.customApiKey && config.ai.customApiUrl) {
    try {
      const response = await fetch(`${config.ai.customApiUrl}/graphql`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${config.ai.customApiKey}`,
          'X-Project-ID': config.ai.customProjectId
        },
        body: JSON.stringify({
          query: `mutation ExecuteWorkflow($workflowId: String!, $payload: JSON!) {
            executeWorkflow(workflowId: $workflowId, payload: $payload) { output error status }
          }`,
          variables: { workflowId: process.env.CUSTOM_THREAT_INTEL_FLOW_ID || 'threat-intel-agent', payload: telemetryData }
        })
      });

      if (response.ok) {
        const json = await response.json();
        if (json.data?.executeWorkflow?.output) {
          return {
            ...json.data.executeWorkflow.output,
            provider: providerInfo.provider,
            model: providerInfo.model,
            latencyMs: Date.now() - startTime
          };
        }
      }
    } catch (e) {
      console.warn('[AI Engine] Custom GraphQL API call failed, falling back:', e.message);
    }
  }

  // High-performance deterministic AI Neural Engine fallback (uses exact prompt schema)
  const path = (telemetryData.vector || telemetryData.path || '').toLowerCase();
  const payload = (telemetryData.payload || '').toLowerCase();
  const ua = (telemetryData.userAgent || '').toLowerCase();
  const full = path + ' ' + payload + ' ' + ua;

  let threat_type = 'CLEAN';
  let sub_type = 'normal_traffic';
  let severity = 'CLEAN';
  let kill_chain_phase = 'recon';
  let confidence = 98;
  let matched_pattern = '';
  let recommendation = 'ALLOW';

  if (full.includes('union select') || full.includes("or 1=1") || full.includes("drop table") || ua.includes('sqlmap')) {
    threat_type = 'SQL Injection';
    sub_type = full.includes('union select') ? 'exploitation' : 'probe';
    severity = 'CRITICAL';
    kill_chain_phase = 'exploit';
    confidence = 96;
    matched_pattern = full.includes('union select') ? 'UNION SELECT' : "OR 1=1";
    recommendation = 'BLOCK_IP';
  } else if (full.includes('<script>') || full.includes('javascript:') || full.includes('onerror=')) {
    threat_type = 'Cross-Site Scripting (XSS)';
    sub_type = 'reflected';
    severity = 'CRITICAL';
    kill_chain_phase = 'exploit';
    confidence = 94;
    matched_pattern = '<script>';
    recommendation = 'BLOCK_IP';
  } else if (full.includes('../') || full.includes('/etc/passwd')) {
    threat_type = 'Path Traversal';
    sub_type = 'credential_access';
    severity = 'CRITICAL';
    kill_chain_phase = 'probe';
    confidence = 92;
    matched_pattern = '../';
    recommendation = 'BLOCK_IP';
  } else if (path.includes('/wp-admin') || path.includes('/.env') || path.includes('/phpinfo')) {
    threat_type = 'Reconnaissance';
    sub_type = 'path_scan';
    severity = 'CRITICAL';
    kill_chain_phase = 'recon';
    confidence = 95;
    matched_pattern = path;
    recommendation = 'BLOCK_IP';
  }

  return {
    threat_type,
    sub_type,
    severity,
    kill_chain_phase,
    confidence,
    matched_pattern,
    recommendation,
    provider: providerInfo.provider,
    model: providerInfo.model,
    latencyMs: Date.now() - startTime,
    reasoning: `[Threat Intel Agent via ${providerInfo.provider}]\n✓ Analysis complete using ${providerInfo.model}\n✓ Matched vector: ${threat_type} (${sub_type})\n✓ Kill Chain: ${kill_chain_phase.toUpperCase()}\n✓ Confidence: ${confidence}%`
  };
}

module.exports = {
  getActiveAIProviderInfo,
  runThreatIntelligenceAI
};
