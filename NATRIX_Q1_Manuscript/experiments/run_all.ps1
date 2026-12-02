<#
    Ordered pipeline for the NATRIX evidence.

    Usage, from this directory or the package root:
        .\experiments\run_all.ps1                  # protocol, formal, latency, tables
        .\experiments\run_all.ps1 -WithCorpora     # also rebuild the detection results
        .\experiments\run_all.ps1 -SkipFormal      # protocol and latency only

    -WithCorpora needs the raw corpora under data/raw/ (see data/README.md).
    TLC is skipped when tools/tla2tools.jar or the bundled JRE is absent.

    Node dependencies: cd ..\Ai-Agent\proxy; npm install
#>
param(
    [switch]$WithCorpora,
    [switch]$SkipFormal
)

$ErrorActionPreference = 'Stop'
# The paper evaluates the 22-D contract; the code default is the earlier 20-D
# export, which this package does not ship.
$env:NATRIX_GATE_CONTRACT = 'v3'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here            # NATRIX_Q1_Manuscript
$pkg = Split-Path -Parent $root             # package or workspace root
$ai = Join-Path $pkg 'Ai-Agent'

function Step([string]$name, [scriptblock]$body) {
    Write-Host "== $name" -ForegroundColor Cyan
    & $body
    if ($LASTEXITCODE -ne 0) { throw "$name failed (exit $LASTEXITCODE)" }
}

Push-Location $root
try {
    Step 'protocol: state machine (25)' { node (Join-Path $ai 'proxy\policy\test_cppp.js') }
    Step 'protocol: audit store (13)'   { node (Join-Path $ai 'proxy\policy\test_store.js') }
    Step 'adversarial proposer'         { node (Join-Path $ai 'proxy\policy\test_poisoning.js') }
    Step 'end-to-end enforcement'       { node (Join-Path $ai 'proxy\policy\test_e2e.js') }

    if (-not $SkipFormal) {
        Step 'formal: property tests' { python -m pytest experiments\tests\test_formal.py -q }

        $tla = Join-Path $root 'tools\tla2tools.jar'
        $java = Join-Path $root 'tools\jre17\jdk-17.0.20.1+1-jre\bin\java.exe'
        if ((Test-Path $tla) -and (Test-Path $java)) {
            Step 'formal: mutants' { python artifacts\formal\mutation_test.py }
            Push-Location artifacts\formal
            try {
                Step 'TLC: one rule'  { & $java -XX:+UseParallelGC -cp $tla tlc2.TLC -config Cppp_small.cfg -workers 4 Cppp.tla }
                Step 'TLC: two rules' { & $java -XX:+UseParallelGC -cp $tla tlc2.TLC -config Cppp_two.cfg -workers 4 Cppp.tla }
            } finally { Pop-Location }
        } else {
            Write-Host '   skip mutants and TLC: tools\tla2tools.jar or tools\jre17 not present' -ForegroundColor Yellow
        }
    }

    Step 'latency: in-process ONNX' {
        node experiments\scripts\latency_bench.js `
            experiments\results\latency\latency_inputs.json `
            experiments\results\latency\latency_report.json
    }

    if ($WithCorpora) {
        if (-not (Test-Path data\raw)) { throw 'data\raw is missing; see data\README.md' }
        Step 'corpora: SR-BH and WCP' { python experiments\scripts\build_srbh_requests.py; python experiments\scripts\build_openappsec.py }
        Step 'corpora: calibration'   { python experiments\scripts\calibrate_corpora.py }
        Step 'detection: P1 and P2'   {
            python experiments\scripts\evaluate_corpora.py --corpora csic ecml srbh --protocols P1 P2 --operating-points
        }
        Step 'detection: views' {
            python experiments\scripts\natrix_views.py --corpus csic --protocol P1
            python experiments\scripts\natrix_views.py --corpus srbh20k --protocol P1
        }
        Step 'detection: detector table' { python experiments\scripts\compare_detectors.py --corpus csic }
        Step 'detection: deployment boundary' { python experiments\scripts\deployment_boundary.py }
    }

    Step 'tables' {
        python experiments\scripts\make_short_detector_table.py
        python experiments\scripts\make_revision_tables.py
        python experiments\scripts\make_revision_figures.py
        python experiments\scripts\make_result_tables.py
    }

    Step 'manuscript' {
        python paper\build_manuscript.py --source paper\manuscript_jisa.md --stem NATRIX_jisa
    }

    Write-Host 'done' -ForegroundColor Green
} finally {
    Pop-Location
}
