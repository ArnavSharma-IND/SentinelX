# Known Limitations

1. **Docker Execution Environment:** Dockerfiles, Compose configs, and Nginx reverse proxy are provided, but live container builds could not be executed on the development host because Docker is not installed in this environment.
2. **External LLM & Embedding Models:** When `GEMINI_API_KEY` or `OPENAI_COMPATIBLE_API_KEY` is unset, SentinelX operates in documented Offline Deterministic Mode; FAISS uses deterministic character-ngram/token hashing instead of downloading SentenceTransformer weights at runtime.
3. **UI/UX Visual Reference:** The separate MindAI HTML/CSS visual reference was not present in the workspace, so the frontend uses a clean minimal Tailwind layout wired to all real `/api/v1` endpoints.
4. **Adversarial Benchmark:** Built-in 14-scenario suite uses synthetic payloads and deterministic baseline evaluators; live external LLM red-teaming requires configuring an external LLM provider key.
5. **Deep Learning Extension:** Current ML pipeline implements `IsolationForest`, `OneClassSVM`, `RandomForestClassifier`, and statistical z-score baselines; PyTorch sequence models (LSTM/GRU/Transformer) are not yet trained in this release.
