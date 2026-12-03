# Contributing to Drover

Thank you for your interest in contributing to **Drover**!

## Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/download)
- [PowerShell 7.4+](https://github.com/PowerShell/PowerShell)
- [Pester 5](https://pester.dev/) (`Install-Module Pester -Force`)

## Local Build & Test

Run the unified build and test script from the repository root:

```pwsh
./build.ps1
```

This will:
1. Compile `Drover.Core`, `Drover.PowerShell`, `Drover.Cli`, and `Drover.Core.Tests`.
2. Stage the binary PowerShell module into `module/Drover/bin`.
3. Execute all C# xUnit tests.
4. Execute all PowerShell Pester 5 integration tests against the staged `Drover` module.

## Pull Request Guidelines

- Add unit tests in `tests/Drover.Core.Tests/` for new converters, parsers, validators, or REST payload builders.
- Add Pester coverage in `tests/Drover.PowerShell.Tests/Drover.Tests.ps1` for new PowerShell cmdlets or functions.
- Keep `examples/drover.yaml` valid so `drover validate examples/drover.yaml` passes in CI.
- Never commit live Azure credentials, tenant IDs, or private Threat Intelligence feeds.
