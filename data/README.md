# Data

The security standards used by this project are **not distributed in this repository**:
several of them (CIS Benchmarks, ISO/IEC 27001) are licensed and may not be redistributed.
Everything under `data/` except this file and `samples/` is git-ignored.

## Layout

```
data/
├── raw/            # documents you download (one sub-folder per framework)
│   ├── nist/
│   ├── cis/
│   ├── iso27001/
│   ├── owasp/
│   └── mitre/
├── mappings/       # official cross-framework mappings
├── processed/      # generated: normalized Control Catalog
└── samples/        # small example configuration files (committed)
```

## What to download

The exact list of files, versions and download links is completed as each framework's parser
is implemented (Phase 1).
