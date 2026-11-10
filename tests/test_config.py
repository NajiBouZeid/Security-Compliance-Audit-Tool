from sca.core.config import PROJECT_ROOT, Settings


def test_yaml_values_are_loaded():
    s = Settings()
    assert s.llm.provider == "ollama"
    assert s.retrieval.top_k_rerank > 0


def test_env_var_overrides_yaml(monkeypatch):
    monkeypatch.setenv("SCA_LLM__GENERATOR_MODEL", "test-model")
    assert Settings().llm.generator_model == "test-model"


def test_relative_paths_resolve_to_project_root():
    s = Settings()
    assert s.paths.resolved("data_raw") == PROJECT_ROOT / "data" / "raw"
