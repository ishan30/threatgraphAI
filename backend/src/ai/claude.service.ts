import Anthropic from '@anthropic-ai/sdk';

// The only file that talks to the Anthropic API. The key is read from the environment
// by the SDK and never leaves the backend.

export function getModel(): string {
  return process.env.CLAUDE_MODEL ?? 'claude-haiku-5-5';
}

export function aiConfigured(): boolean {
  return Boolean(process.env.ANTHROPIC_API_KEY);
}

let client: Anthropic | null = null;
function getClient(): Anthropic {
  if (!client) client = new Anthropic(); // reads ANTHROPIC_API_KEY
  return client;
}

/** One non-streaming call with structured JSON output. Caller checks stop_reason and reads the text block. */
export async function callClaude(system: string, user: string, schema: Record<string, unknown>) {
  const effort = (process.env.CLAUDE_EFFORT ?? 'medium') as 'low' | 'medium' | 'high';
  return getClient().messages.create(
    {
      model: getModel(),
      max_tokens: 8000,
      system,
      messages: [{ role: 'user', content: user }],
      output_config: { effort, format: { type: 'json_schema', schema } },
    },
    { timeout: 45_000, maxRetries: 1 },
  );
}
