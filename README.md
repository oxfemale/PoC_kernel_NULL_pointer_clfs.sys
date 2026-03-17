# PoC: Kernel NULL Pointer Dereference in clfs.sys

> **Status: Won't Fix** — Reported to MSRC and closed as non-exploitable for EoP.

![poc](example1.png)

![poc](example2.png)

## Overview

This is a Proof-of-Concept demonstrating a kernel NULL pointer dereference vulnerability in `clfs.sys` on specific Windows builds. The vulnerability allows a local user to reliably trigger a kernel panic (BSoD) by calling `CreateFileMappingW` on a handle to a CLFS log file.

The crash occurs in `nt!MiCallCreateSectionFilters` when it attempts to acquire a `FastMutex` from an `FSRTL_ADVANCED_FCB_HEADER` structure associated with a CLFS log file. The `FastMutex` pointer is `NULL`, leading to an access violation inside `ExAcquireFastMutex`.

Microsoft does not consider NULL dereferences exploitable for privilege escalation since Windows 8 due to NULL page remapping prevention, hence the **Won't Fix** decision.

exploit @oxfemale / https://x.com/bytecodevm


## Affected Versions

| OS | Build Number |
|---|---|
| Windows 11 24H2 | 26100 |
| Windows 11 25H2 (Insider) | 27718 |
| Windows Server 2025 | 26100 |

## Patched Versions

Builds **>= 28700** (Windows 11 26H2 and later) are not affected.

## Technical Details

- **Crash location:** `nt!MiCallCreateSectionFilters`
- **Root cause:** NULL `FastMutex` pointer in `FSRTL_ADVANCED_FCB_HEADER` of a CLFS log file
- **Trigger:** `CreateFileMappingW` on a handle obtained via `CreateLogFile`
- **Impact:** Kernel DoS (BSoD) — no EoP due to NULL page remapping mitigation

## Features

- Automatic detection of vulnerable builds via `RtlGetVersion`
- Unique temporary log file creation per run
- Multi-threading support to increase reliability
- Command-line arguments for thread count customization
- Extended logging and error handling

## Requirements

- Windows SDK with CLFS support (`clfsw32.h`, `Clfsw32.lib`)
- Visual Studio 2022 (C++20)
- Must be run on a vulnerable build (see table above)

## Build

Open the solution in **Visual Studio 2022** and build in `Release` or `Debug` configuration.

```
msbuild PoC_kernel_NULL_pointer_clfs.sys.vcxproj /p:Configuration=Release /p:Platform=x64
```

## Usage

```
PoC_kernel_NULL_pointer_clfs.sys.exe [thread_count]
```

| Argument | Description | Default |
|---|---|---|
| `thread_count` | Number of threads (1–20) | `1` |

**Example:**

```
PoC_kernel_NULL_pointer_clfs.sys.exe 4
```

> ?? **WARNING:** Running this PoC on a vulnerable system **will cause an immediate BSoD and system reboot**. Only run in a controlled test environment (VM).

## Disclosure

- **Researcher:** Baptiste Cr?pin (CravateRouge Ltd)
- **Reported to:** Microsoft Security Response Center (MSRC)
- **MSRC Response:** Won't Fix — NULL dereferences are not considered exploitable for EoP since Windows 8
- **Date:** 2026-03-17

## Disclaimer

This PoC is provided **for educational and research purposes only**. The author and contributors are not responsible for any misuse or damage caused by this software. Do not run on production systems.
