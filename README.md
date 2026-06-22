# 🛡️ ThreatCanvas

**Threat modeling as simple as drawing a flowchart.**

ThreatCanvas is an open-source threat modeling platform powered by the **STRIDE** methodology. Draw your architecture, get security threats automatically — no security expertise required.

## ✨ Features

- **Drag-and-drop diagram builder** — User, Browser, API, Database, Auth, Queue, Cloud Storage, and more
- **Automatic STRIDE analysis** — Spoofing, Tampering, Repudiation, Info Disclosure, DoS, Elevation of Privilege
- **DREAD scoring** — Auto-scored risk levels (Critical / High / Medium / Low)
- **Beginner mode** — Plain-English explanations: What happened? Why care? How to fix?
- **Advanced mode** — CWE, OWASP, attack paths, DREAD scores
- **Attack path visualization** — Step-by-step attacker kill chains
- **Export** — Markdown, JSON reports with full threat registers
- **Multi-AI** — OpenAI, Anthropic, or local Ollama (free, private)
- **Zero config** — SQLite by default, PostgreSQL optional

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
