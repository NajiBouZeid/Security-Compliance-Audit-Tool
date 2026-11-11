# Data

The security standards used by this project are **not distributed in this repository**:
several of them (CIS Benchmarks, CIS Controls, ISO/IEC 27001) are licensed and may not be
redistributed. Everything under `data/` except this file and `samples/` is git-ignored.

Every source is declared in [`configs/sources.yaml`](../configs/sources.yaml) and its SHA-256 is
recorded in `data/raw/sources.lock.json` the first time it is seen. Ingestion refuses a file whose
hash later changes (protection against tampered / poisoned documents).

## 1. Automatic downloads (free, public)

```bash
uv run python scripts/download_sources.py
```

| Source | Licence |
|---|---|
| NIST SP 800-53 Rev. 5 - OSCAL JSON catalog | Public domain |
| NIST Cybersecurity Framework 2.0 - OSCAL JSON catalog | Public domain |
| MITRE ATT&CK Enterprise - STIX 2.1 bundle | MITRE ATT&CK terms of use |
| OWASP ASVS 5.0.0 - JSON | CC BY-SA 4.0 |
| CTID Mappings Explorer - NIST 800-53 ↔ ATT&CK, CIS Controls 8.1 ↔ ATT&CK | Apache 2.0 |

## 2. Manual downloads

Place each file at the exact path shown, then run `uv run python scripts/download_sources.py`
again to register its hash.

| Source | Where to get it | Save as (under `data/`) |
|---|---|---|
| CIS Controls v8.1.2 (Excel) | [cisecurity.org/controls](https://www.cisecurity.org/controls/cis-controls-list) - free registration | `raw/cis/CIS_Controls_v8.1.2.xlsx` |
| CIS Controls v8.1.2 guide (PDF) | same page | `raw/cis/CIS_Controls_Guide_v8.1.2.pdf` |
| CIS Benchmarks (PDF) | [cisecurity.org/cis-benchmarks](https://www.cisecurity.org/cis-benchmarks) - free registration | `raw/cis/benchmarks/<original file name>` |
| ANSSI - Guide d'hygiène informatique (42 mesures, FR) | [cyber.gouv.fr](https://cyber.gouv.fr) | `raw/anssi/guide_hygiene_informatique_anssi.pdf` |
| ANSSI - EBIOS Risk Manager guide (EN) | [cyber.gouv.fr](https://cyber.gouv.fr) | `raw/anssi/anssi-guide-ebios_risk_manager-en-v1.0.pdf` |
| ANSSI - EBIOS RM fiches méthodes (FR) | [cyber.gouv.fr](https://cyber.gouv.fr) | `raw/anssi/fiches-methodes-ebios_projet-1.pdf` |
| NIST OLIR - SP 800-53 r5 ↔ ISO/IEC 27001:2022 (Excel) | [OLIR reference 155](https://csrc.nist.gov/projects/olir/informative-reference-catalog/details?referenceId=155) | `mappings/olir_nist-800-53-rev5_iso-27001-2022.xlsx` |
| ISO/IEC 27001:2022 clause and Annex A titles (CSV) | Build from your licensed copy (see below) | `raw/iso27001/iso27001_2022_annex_a.csv` |

Benchmarks currently configured: Debian Linux 12 v2.0.0, Windows 11 Enterprise v5.1.0,
Windows Server 2019 v5.0.0, Docker v1.8.0, NGINX v3.0.0, PostgreSQL 16 v1.1.0.
To add another benchmark, copy one of the `cis-bench-*` entries in `configs/sources.yaml`:
no code change is needed.

### ISO/IEC 27001 CSV format

ISO text is copyrighted, so only identifiers and titles are used by default:

```
control_id,kind,theme,title
6.1.2,clause,Planning,Information security risk assessment
A.8.5,control,Technological controls,Secure authentication
```

`kind` is `clause` (clauses 4-10) or `control` (Annex A). If you hold a licensed copy you may add
a `text` column; it is picked up automatically.

## 3. Build the catalog

```bash
uv run python scripts/build_catalog.py
```

Outputs (git-ignored):
- `processed/catalog/<source-id>.jsonl` - one normalized `Control` per line
- `processed/mappings.jsonl` - validated cross-framework links (CTID, NIST OLIR, CIS Benchmarks)

## Layout

```
data/
├── raw/            # downloaded documents (one sub-folder per publisher) + sources.lock.json
├── mappings/       # official cross-framework mappings
├── processed/      # generated catalog and mappings
└── samples/        # small example configuration files (committed)
```
