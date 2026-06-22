# 🛡️ ThreatCanvas

**Threat modeling as simple as drawing a flowchart.**

ThreatCanvas is an open-source threat modeling platform powered by the **STRIDE** methodology. Draw your architecture, get security threats automatically — no security expertise required.

## 🆚 What makes ThreatCanvas different

Most STRIDE tools force a single trade-off: either a **manual desktop modeler** (e.g. Microsoft Threat Modeling Tool, OWASP Threat Dragon) where *you* write every threat by hand, **or** a **cloud AI tool** that sends your architecture to a third-party LLM and won't run without it. ThreatCanvas refuses that trade-off.

> **The problem:** teams either spend hours hand-authoring threats, or they hand their architecture to an AI service they can't run offline, audit, or trust with sensitive designs.
>
> **The solution:** ThreatCanvas ships a **deterministic STRIDE rules engine** that produces a complete threat register with **zero AI and zero API keys**, and lets any user **opt into AI per model** when they want richer, context-tailored threats. You pick the engine; the tool never forces one on you.

| | Microsoft TMT | OWASP Threat Dragon | Typical AI tools | **ThreatCanvas** |
|---|---|---|---|---|
| Runs with **no AI / no API key** | ✅ (manual) | ✅ (manual) | ❌ | ✅ **automatic rules engine** |
| **Auto-generates** threats | ❌ | ❌ | ✅ | ✅ (rules **and** AI) |
| **Offline / self-hosted** | Desktop only | ✅ | ❌ usually | ✅ (incl. local Ollama) |
| **AI when you want it** | ❌ | ❌ | forced | ✅ **opt-in per model** |
| Beginner plain-English mode | ❌ | ❌ | varies | ✅ |
| DREAD scoring + attack paths | partial | partial | varies | ✅ |
| Reproducible / auditable output | ✅ | ✅ | ❌ (non-deterministic) | ✅ in rules mode |

**Why it matters:** the rules engine is deterministic and reproducible (the same diagram always yields the same threats — ideal for CI, compliance, and audits), while AI mode adds tailored depth when you have a key and the data sensitivity allows it. Privacy-sensitive teams stay fully offline; everyone else can flip one toggle for AI.

## ✨ Features

- **Drag-and-drop diagram builder** — User, Browser, API, Database, Auth, Queue, Cloud Storage, and more
- **Automatic STRIDE analysis** — Spoofing, Tampering, Repudiation, Info Disclosure, DoS, Elevation of Privilege
- **DREAD scoring** — Auto-scored risk levels (Critical / High / Medium / Low)
- **Beginner mode** — Plain-English explanations: What happened? Why care? How to fix?
- **Advanced mode** — CWE, OWASP, attack paths, DREAD scores
- **Attack path visualization** — Step-by-step attacker kill chains
- **Export** — Markdown, JSON reports with full threat registers
- **Two engines, your choice** — a built-in **deterministic rules engine** (no AI, no API key, fully offline) *or* **AI-assisted analysis** — toggle per model
- **Multi-AI (optional)** — OpenAI, Anthropic, or local Ollama (free, private)
- **Zero config** — SQLite by default, PostgreSQL optional; works with **no AI provider at all**

## 🚀 Quick Start (5 minutes)

### Option 1: Docker run
```bash
docker run -p 8080:80 \
  -e OPENAI_API_KEY=sk-your-key \
  -v threatcanvas_data:/data \
  ghcr.io/your-org/threatcanvas:latest
```
Open http://localhost:8080

### Option 2: Docker Compose
```bash
git clone https://github.com/your-org/threatcanvas
cd threatcanvas
cp .env.example .env
# Edit .env and add your AI API key
docker compose up -d
```
Open http://localhost:8080

### Option 3: Helm (Kubernetes)
```bash
helm repo add threatcanvas https://charts.your-org.com
helm install threatcanvas threatcanvas/threatcanvas \
  --set secrets.OPENAI_API_KEY=sk-your-key
```

### Option 4: Local development
```bash
# Backend
cd backend && pip install -r requirements.txt
uvicorn app.main:app --reload

# Frontend
cd frontend && npm install && npm run dev
```

### Option 5: Use local AI (free, no API key)
```bash
# Install Ollama: https://ollama.com
ollama pull llama3
cp .env.example .env
# Set AI_PROVIDER=ollama in .env
docker compose up -d
```

## 🎯 How It Works

1. **Draw** — Drag components (API, Database, Auth, etc.) onto the canvas
2. **Connect** — Draw connections between components
3. **Analyze** — Click "Analyze Threats" — STRIDE engine runs automatically
4. **Review** — Browse threats with beginner explanations or advanced technical details
5. **Export** — Download Markdown or JSON threat register

## 🤖 AI vs 🛡️ Rules — your choice, per model

ThreatCanvas has **two analysis engines**, selectable with a toggle in the editor (next to Beginner/Advanced). The choice is a **user preference saved per threat model**.

| | 🛡️ **Rules engine** (default) | ✨ **AI-assisted** |
|---|---|---|
| API key required | **No** | Yes (OpenAI / Anthropic) — or free local Ollama |
| Network calls | **None** — fully offline | Calls your configured provider |
| Output | Deterministic & reproducible | Tailored to component properties & connections |
| Cost | Free | Per provider / free with Ollama |
| Best for | CI, audits, sensitive designs, air-gapped use | Deeper, context-specific threats |

- **Rules mode** uses a curated STRIDE template library plus a generic fallback, so **every component always gets a full set of threats** — no AI involved.
- **AI mode** is **opt-in**. It only becomes selectable when a provider is actually configured (`AI_ENABLED=true` **and** a key for the selected `AI_PROVIDER`). If AI is unavailable or a call fails, ThreatCanvas **automatically falls back to the rules engine** so analysis never breaks.
- Set `AI_ENABLED=false` to hard-disable AI for the whole deployment (the toggle is shown disabled, everything runs on rules). Check availability at runtime via `GET /api/config` → `ai_available`.

## 🔐 STRIDE Engine

For each component, ThreatCanvas automatically checks:

| Letter | Category | Example |
|--------|----------|---------|
| **S** | Spoofing | Fake login page, JWT forgery |
| **T** | Tampering | SQL injection, parameter manipulation |
| **R** | Repudiation | Missing audit logs, deniable transactions |
| **I** | Info Disclosure | Public S3 buckets, API over-exposure |
| **D** | Denial of Service | Rate limit absence, resource exhaustion |
| **E** | Elevation of Privilege | IDOR, broken access control |

## ⚙️ Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `AI_ENABLED` | `true` | Allow AI analysis. Set `false` to run rules-only everywhere (no key needed) |
| `AI_PROVIDER` | `openai` | `openai` \| `anthropic` \| `ollama` |
| `OPENAI_API_KEY` | — | OpenAI API key |
| `ANTHROPIC_API_KEY` | — | Anthropic API key |
| `AUTH_ENABLED` | `false` | Enable multi-user mode |
| `POSTGRES_URL` | — | PostgreSQL URL (SQLite default) |
| `PORT` | `8080` | Frontend port |

## 🤝 Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). All contributions welcome.

## 📄 License

MIT License — see [LICENSE](LICENSE)
