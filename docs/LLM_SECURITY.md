# LLM Security Controls

1. Untrusted log text is isolated in Channel B and never treated as system instructions.
2. Retrieved FAISS evidence is tagged with provenance metadata and `channel_a` filtering.
3. No autonomous remediation, shell execution, or database mutation tools are granted to the LLM.
4. All factual claims are verified deterministically against PostgreSQL/SQLAlchemy `SecurityEvent` records.
