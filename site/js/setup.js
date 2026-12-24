// Setting Atlas up: choose a model and the commands follow it. Names match .env.example and atlas.toml.example.
const MODELS = [
  { name: 'Ollama', id: 'ollama', model: 'llama3.1', note: 'Runs on your computer. No key, and prompts stay on this machine.' },
  { name: 'LM Studio', id: 'lmstudio', note: 'Runs on your computer. No key, and prompts stay on this machine.' },
  { name: 'Claude', id: 'anthropic', key: 'ANTHROPIC_API_KEY' },
  { name: 'OpenAI', id: 'openai', key: 'OPENAI_API_KEY' },
  { name: 'Gemini', id: 'gemini', key: 'GEMINI_API_KEY' },
  { name: 'Grok', id: 'grok', key: 'XAI_API_KEY' },
];

export function startSetup() {
  const $ = id => document.getElementById(id), box = $('models'), code = $('commands'), copy = $('copy');
  function choose(m) {
    [...box.children].forEach((b, i) => b.setAttribute('aria-pressed', MODELS[i] === m));
    const first = m.key ? `uv run atlas secrets set ${m.key}` : m.model ? `ollama pull ${m.model}` : '';
    code.textContent = ['git clone https://github.com/Master07/atlas.git', 'cd atlas && uv sync', first, 'uv run atlas web'].filter(Boolean).join('\n');
    $('config').textContent = `provider = "${m.id}"\nmodel = "${m.model ?? 'the model you use'}"`;
    $('model-note').textContent = m.note ?? 'Uses your own key, kept in your computer’s keychain. The provider sees what Atlas reads.';
  }
  box.append(...MODELS.map(m => { const b = document.createElement('button'); b.type = 'button'; b.textContent = m.name; b.onclick = () => choose(m); return b; }));
  choose(MODELS[0]);
  copy.onclick = async () => {
    try { await navigator.clipboard.writeText(code.textContent); copy.textContent = 'Copied'; }
    catch { getSelection().selectAllChildren(code); copy.textContent = 'Selected'; }
    setTimeout(() => { copy.textContent = 'Copy'; }, 1600);
  };
}
