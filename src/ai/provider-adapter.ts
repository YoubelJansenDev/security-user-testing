import fs from 'node:fs';
import type {
  AiNarrative,
  AiProviderName,
  ScreenshotEvidence,
  SecurityAuditResult,
  UserAuditResult,
} from '../types/audit.js';
import { AiNarrativeSchema } from '../utils/config-schema.js';
import {
  buildDeterministicSecurityNarrative,
  buildDeterministicUserNarrative,
} from './fallback.js';
import { buildSecurityAiPrompt, buildUserUxAiPrompt } from './prompts.js';

export interface AiAdapterOptions {
  provider: AiProviderName;
  model?: string;
  timeoutMs?: number;
  env?: NodeJS.ProcessEnv;
}

interface ImageAttachment {
  mimeType: string;
  base64: string;
}

const DEFAULT_MODELS: Record<AiProviderName, string> = {
  gemini: 'gemini-2.5-flash',
  openai: 'gpt-4o-mini',
  anthropic: 'claude-3-5-sonnet-latest',
  ollama: 'llama3.2-vision',
};

function loadScreenshotAttachments(screenshots: ScreenshotEvidence[], maxCount = 4): ImageAttachment[] {
  const attachments: ImageAttachment[] = [];
  for (const shot of screenshots.slice(0, maxCount)) {
    try {
      const buf = fs.readFileSync(shot.absolutePath);
      if (buf.byteLength > 2 * 1024 * 1024) continue; // skip >2MB images
      attachments.push({
        mimeType: shot.mimeType,
        base64: buf.toString('base64'),
      });
    } catch {
      // skip missing screenshot
    }
  }
  return attachments;
}

export function extractJsonObject(rawText: string): unknown {
  const trimmed = rawText.trim();
  const fenced = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced?.[1]?.trim() ?? trimmed;

  const firstBrace = candidate.indexOf('{');
  const lastBrace = candidate.lastIndexOf('}');
  if (firstBrace === -1 || lastBrace === -1 || lastBrace <= firstBrace) {
    throw new Error('Respons AI tidak memuat objek JSON valid.');
  }
  return JSON.parse(candidate.slice(firstBrace, lastBrace + 1));
}

async function callGemini(
  prompt: string,
  images: ImageAttachment[],
  model: string,
  apiKey: string,
  timeoutMs: number,
): Promise<string> {
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
  const parts: Array<Record<string, unknown>> = [{ text: prompt }];

  for (const img of images) {
    parts.push({
      inline_data: {
        mime_type: img.mimeType,
        data: img.base64,
      },
    });
  }

  const res = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-goog-api-key': apiKey,
    },
    body: JSON.stringify({
      contents: [{ role: 'user', parts }],
      generationConfig: {
        responseMimeType: 'application/json',
        temperature: 0.2,
      },
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (!res.ok) {
    throw new Error(`Gemini API HTTP ${res.status}`);
  }

  const data = (await res.json()) as {
    candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
  };
  const text = data.candidates?.[0]?.content?.parts?.[0]?.text;
  if (!text) {
    throw new Error('Gemini API mengembalikan respons kosong.');
  }
  return text;
}

async function callOpenAi(
  prompt: string,
  images: ImageAttachment[],
  model: string,
  apiKey: string,
  timeoutMs: number,
): Promise<string> {
  const content: Array<Record<string, unknown>> = [{ type: 'text', text: prompt }];
  for (const img of images) {
    content.push({
      type: 'image_url',
      image_url: { url: `data:${img.mimeType};base64,${img.base64}` },
    });
  }

  const res = await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      temperature: 0.2,
      response_format: { type: 'json_object' },
      messages: [{ role: 'user', content }],
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (!res.ok) {
    throw new Error(`OpenAI API HTTP ${res.status}`);
  }

  const data = (await res.json()) as {
    choices?: Array<{ message?: { content?: string } }>;
  };
  const text = data.choices?.[0]?.message?.content;
  if (!text) {
    throw new Error('OpenAI API mengembalikan respons kosong.');
  }
  return text;
}

async function callAnthropic(
  prompt: string,
  images: ImageAttachment[],
  model: string,
  apiKey: string,
  timeoutMs: number,
): Promise<string> {
  const content: Array<Record<string, unknown>> = [{ type: 'text', text: prompt }];
  for (const img of images) {
    content.push({
      type: 'image',
      source: {
        type: 'base64',
        media_type: img.mimeType,
        data: img.base64,
      },
    });
  }

  const res = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': apiKey,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({
      model,
      max_tokens: 4096,
      temperature: 0.2,
      messages: [{ role: 'user', content }],
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (!res.ok) {
    throw new Error(`Anthropic API HTTP ${res.status}`);
  }

  const data = (await res.json()) as {
    content?: Array<{ type?: string; text?: string }>;
  };
  const text = data.content?.find((c) => c.type === 'text')?.text;
  if (!text) {
    throw new Error('Anthropic API mengembalikan respons kosong.');
  }
  return text;
}

async function callOllama(
  prompt: string,
  images: ImageAttachment[],
  model: string,
  baseUrl: string,
  timeoutMs: number,
): Promise<string> {
  const endpoint = `${baseUrl.replace(/\/+$/, '')}/api/chat`;
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model,
      stream: false,
      format: 'json',
      messages: [
        {
          role: 'user',
          content: prompt,
          ...(images.length > 0 ? { images: images.map((i) => i.base64) } : {}),
        },
      ],
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (!res.ok) {
    throw new Error(`Ollama API HTTP ${res.status}`);
  }

  const data = (await res.json()) as { message?: { content?: string } };
  const text = data.message?.content;
  if (!text) {
    throw new Error('Ollama API mengembalikan respons kosong.');
  }
  return text;
}

async function invokeProvider(
  prompt: string,
  images: ImageAttachment[],
  options: AiAdapterOptions,
): Promise<AiNarrative> {
  const env = options.env ?? process.env;
  const provider = options.provider;
  const model = options.model || DEFAULT_MODELS[provider];
  const timeoutMs = options.timeoutMs ?? Number(env.AI_TIMEOUT_MS || 45_000);

  let rawText: string;

  if (provider === 'gemini') {
    const key = env.GEMINI_API_KEY?.trim();
    if (!key) throw new Error('GEMINI_API_KEY belum diisi di .env');
    rawText = await callGemini(prompt, images, model, key, timeoutMs);
  } else if (provider === 'openai') {
    const key = env.OPENAI_API_KEY?.trim();
    if (!key) throw new Error('OPENAI_API_KEY belum diisi di .env');
    rawText = await callOpenAi(prompt, images, model, key, timeoutMs);
  } else if (provider === 'anthropic') {
    const key = env.ANTHROPIC_API_KEY?.trim();
    if (!key) throw new Error('ANTHROPIC_API_KEY belum diisi di .env');
    rawText = await callAnthropic(prompt, images, model, key, timeoutMs);
  } else {
    const baseUrl = env.OLLAMA_BASE_URL?.trim() || 'http://127.0.0.1:11434';
    rawText = await callOllama(prompt, images, model, baseUrl, timeoutMs);
  }

  const parsedJson = extractJsonObject(rawText);
  const validated = AiNarrativeSchema.parse({
    ...(parsedJson as Record<string, unknown>),
    generatedBy: `${provider}:${model}`,
  });

  return validated;
}

export async function generateSecurityAiNarrative(
  result: SecurityAuditResult,
  options: AiAdapterOptions,
): Promise<{ narrative: AiNarrative; fallbackReason?: string }> {
  try {
    const prompt = buildSecurityAiPrompt(result);
    const narrative = await invokeProvider(prompt, [], options);
    return { narrative };
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return {
      narrative: buildDeterministicSecurityNarrative(result),
      fallbackReason: reason,
    };
  }
}

export async function generateUserAiNarrative(
  result: UserAuditResult,
  options: AiAdapterOptions,
): Promise<{ narrative: AiNarrative; fallbackReason?: string }> {
  try {
    const prompt = buildUserUxAiPrompt(result);
    const attachments = loadScreenshotAttachments(result.screenshots, 4);
    const narrative = await invokeProvider(prompt, attachments, options);
    return { narrative };
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return {
      narrative: buildDeterministicUserNarrative(result),
      fallbackReason: reason,
    };
  }
}
