import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { getAIProvider, getAIProviderBySpec } from '../../src/ai/provider.js';

const KEYS = ['ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'GOOGLE_API_KEY'] as const;

describe('AI provider default models', () => {
  const saved: Record<string, string | undefined> = {};

  beforeEach(() => {
    for (const k of KEYS) {
      saved[k] = process.env[k];
      delete process.env[k];
    }
    process.env.ANTHROPIC_API_KEY = 'offline-only';
  });

  afterEach(() => {
    for (const k of KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  });

  it('automatic selection does not pick the retired Sonnet 4.5 snapshot', () => {
    const model = getAIProvider()?.model;
    expect(model).toBe('claude-sonnet-4-6');
    expect(model).not.toBe('claude-sonnet-4-5-20250929');
  });

  it('anthropic spec without a model uses the same default', () => {
    expect(getAIProviderBySpec('anthropic')?.model).toBe('claude-sonnet-4-6');
  });

  it('keeps both override paths', () => {
    expect(getAIProvider({ model: 'my-model' })?.model).toBe('my-model');
    expect(getAIProviderBySpec('anthropic/override')?.model).toBe('override');
  });
});
