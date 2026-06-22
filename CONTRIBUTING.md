# Contributing to ThreatCanvas

Thank you for helping make threat modeling accessible to everyone.

## Ways to Contribute

- **New threat templates** — Add STRIDE templates for new component types in `backend/app/services/stride/engine.py`
- **New AI providers** — Implement `AIProvider` in `backend/app/services/ai/provider.py`
- **New diagram components** — Add to `frontend/src/components/diagram/ComponentPalette.tsx`
- **Bug fixes** — Open an issue first, then a PR
- **Documentation** — Always welcome

## Development Setup

```bash
git clone https://github.com/your-org/threatcanvas
cd threatcanvas

# Backend
cd backend
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp ../.env.example .env
uvicorn app.main:app --reload

# Frontend
cd ../frontend
npm install
npm run dev
```

## Adding a New Component Type

1. Add to `STRIDE_MATRIX` in `engine.py` with applicable categories
2. Add threat templates to `THREAT_TEMPLATES` for each category
3. Add the component to `COMPONENTS` array in `ComponentPalette.tsx`

## Pull Request Process

1. Fork the repo
2. Create a feature branch: `git checkout -b feat/new-component-type`
3. Write tests for new functionality
4. Ensure `pytest backend/tests/` passes
5. Open a PR with a clear description of the change

## Code Style

- Python: follow PEP 8, use type hints
- TypeScript: strict mode, no `any` types
- Commit messages: `feat:`, `fix:`, `docs:`, `refactor:`
