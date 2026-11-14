"""Typed application settings.

Priority (highest first): explicit arguments > environment variables > .env file > settings.yaml.
Every module asks for settings through ``get_settings()`` instead of reading files itself,
so configuration lives in exactly one place.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    YamlConfigSettingsSource,
)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
CONFIG_FILE = PROJECT_ROOT / "configs" / "settings.yaml"


class PathsConfig(BaseModel):
    data_raw: Path = Path("data/raw")
    data_processed: Path = Path("data/processed")
    mappings: Path = Path("data/mappings")
    models: Path = Path("models")

    def resolved(self, name: str) -> Path:
        """Return an absolute path (relative paths are relative to the project root)."""
        p: Path = getattr(self, name)
        return p if p.is_absolute() else PROJECT_ROOT / p


class LLMConfig(BaseModel):
    provider: str = "ollama"
    base_url: str = "http://localhost:11434"
    generator_model: str = "qwen2.5:7b"
    helper_model: str = "qwen2.5:1.5b"
    temperature: float = 0.1
    num_ctx: int = 8192
    timeout_s: float = 180


class EmbeddingsConfig(BaseModel):
    model: str = "BAAI/bge-m3"
    device: str = "cuda"
    batch_size: int = 32


class RerankerConfig(BaseModel):
    model: str = "BAAI/bge-reranker-v2-m3"


class VerifierConfig(BaseModel):
    # multilingual: the corpus is EN + FR (ANSSI, EBIOS fiches); an English-only NLI model
    # returns meaningless verdicts on French text
    model: str = "MoritzLaurer/mDeBERTa-v3-base-xnli-multilingual-nli-2mil7"


class SecurityConfig(BaseModel):
    # DeBERTa-v3 injection classifier: guardrail project checkpoint, domain-adapted to
    # compliance text by scripts/train_injection.py (base: models/injection-deberta-v3)
    injection_model: Path = Path("models/injection-deberta-v3-sca")
    threshold_query: float = 0.99       # user questions (the guardrail's tuned threshold)
    threshold_document: float = 0.99    # retrieved chunks / ingested text (calibrated on corpus)
    block_on_heuristic: bool = True     # high-severity heuristic hit blocks even if model is unsure

    def model_path(self) -> Path:
        p = self.injection_model
        return p if p.is_absolute() else PROJECT_ROOT / p


class VectorStoreConfig(BaseModel):
    url: str = "http://localhost:6333"
    collection: str = "controls"


class RetrievalConfig(BaseModel):
    top_k_dense: int = 30
    top_k_sparse: int = 30
    top_k_rerank: int = 5


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SCA_",
        env_nested_delimiter="__",
        env_file=PROJECT_ROOT / ".env",
        yaml_file=CONFIG_FILE,
        extra="ignore",
    )

    paths: PathsConfig = PathsConfig()
    llm: LLMConfig = LLMConfig()
    embeddings: EmbeddingsConfig = EmbeddingsConfig()
    reranker: RerankerConfig = RerankerConfig()
    verifier: VerifierConfig = VerifierConfig()
    security: SecurityConfig = SecurityConfig()
    vector_store: VectorStoreConfig = VectorStoreConfig()
    retrieval: RetrievalConfig = RetrievalConfig()

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (
            init_settings,
            env_settings,
            dotenv_settings,
            YamlConfigSettingsSource(settings_cls),
        )

    def ensure_dirs(self) -> None:
        """Create the local (git-ignored) data/model folders if missing."""
        for name in ("data_raw", "data_processed", "mappings", "models"):
            self.paths.resolved(name).mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()
