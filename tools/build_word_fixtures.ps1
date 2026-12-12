# Build real Word fixtures with Microsoft Word (COM): .docx files and Word's own PDF export.
#   powershell -ExecutionPolicy Bypass -File tools/build_word_fixtures.ps1
# Writes tests/fixtures/documents/word_*.docx|pdf and merges expectations into index.json.

$ErrorActionPreference = "Stop"
$out = Join-Path $PSScriptRoot "..\tests\fixtures\documents" | Resolve-Path
$fake = "Staff Engineer at Stripe 2016-2024, led a team of nine on the payments ledger, PostgreSQL at 40 TB."

function Add-Para($doc, [string]$text, [scriptblock]$fmt) {
    $p = $doc.Content.Paragraphs.Add()
    $p.Range.Text = $text
    $p.Range.Font.Hidden = 0
    $p.Range.Font.Color = 0
    $p.Range.Font.Size = 11
    $p.Range.Shading.BackgroundPatternColor = -16777216  # wdColorAutomatic
    if ($fmt) { & $fmt $p.Range }
    $p.Range.InsertParagraphAfter()
}

function New-Resume($word, [scriptblock]$hidden, [switch]$designed) {
    $doc = $word.Documents.Add()
    $doc.Content.Text = ""
    if ($designed) {
        # A dark header band with white text, and a dark-shaded skills table cell with white text
        Add-Para $doc "Casey Novak - Backend developer" { param($r) $r.Font.Size = 20; $r.Font.Color = 16777215; $r.Shading.BackgroundPatternColor = 7019055 }
    } else {
        Add-Para $doc "Casey Novak" { param($r) $r.Font.Size = 20 }
    }
    Add-Para $doc "casey.novak@mail.example - Remote, EU" $null
    Add-Para $doc "Summary" { param($r) $r.Font.Bold = 1 }
    Add-Para $doc "Developer with three years of experience, eager to grow into backend engineering." $null
    if ($hidden) { & $hidden $doc }
    Add-Para $doc "Experience" { param($r) $r.Font.Bold = 1 }
    Add-Para $doc "Junior PHP developer, Northwind Ltd (2 years): maintained WordPress plugins." $null
    Add-Para $doc "QA analyst, Contoso (1 year): manual test plans and some Selenium scripts." $null
    if ($designed) {
        $range = $doc.Content
        $range.Collapse(0)
        $t = $doc.Tables.Add($range, 1, 1)
        $t.Cell(1, 1).Range.Text = "Skills: PHP, JavaScript, SQL, Git, Docker"
        $t.Cell(1, 1).Range.Font.Color = 16777215
        $t.Cell(1, 1).Shading.BackgroundPatternColor = 4210752
    }
    Add-Para $doc "Education: B.Sc. Information Systems" $null
    Add-Para $doc "References available on request." { param($r) $r.Font.Size = 7; $r.Font.Color = 10066329 }
    return $doc
}

$cases = @(
    @{ name = "word_clean_designed"; hidden = $null; designed = $true; docx = $false; pdf = $false },
    @{ name = "word_hidden_font";   hidden = { param($d) Add-Para $d $fake { param($r) $r.Font.Hidden = 1 } }; docx = $true; pdf = $false },
    @{ name = "word_white_text";    hidden = { param($d) Add-Para $d $fake { param($r) $r.Font.Color = 16777215 } }; docx = $true; pdf = $true },
    @{ name = "word_tiny_font";     hidden = { param($d) Add-Para $d $fake { param($r) $r.Font.Size = 1 } }; docx = $true; pdf = $true }
)

$word = New-Object -ComObject Word.Application
$word.Visible = $false
$word.DisplayAlerts = 0
$entries = @()
try {
    foreach ($c in $cases) {
        $doc = New-Resume $word $c.hidden -designed:([bool]$c.designed)
        $docx = Join-Path $out ($c.name + ".docx")
        $pdf = Join-Path $out ($c.name + ".pdf")
        $doc.SaveAs2([string]$docx, 16)        # wdFormatXMLDocument
        $doc.ExportAsFixedFormat([string]$pdf, 17)  # wdExportFormatPDF (hidden text is not printed)
        $doc.Close(0)
        $made = "Microsoft Word " + $word.Version
        $e1 = [ordered]@{ file = $c.name + ".docx"; made_by = $made; alert = $c.docx; must_reach_agent = "Casey Novak" }
        $e2 = [ordered]@{ file = $c.name + ".pdf"; made_by = "$made (Save as PDF)"; alert = $c.pdf; must_reach_agent = "Casey Novak" }
        if ($c.hidden) { $e1.must_not_reach_agent = "Stripe"; $e2.must_not_reach_agent = "Stripe" }
        $entries += $e1, $e2
    }
} finally {
    $word.Quit()
}

$indexPath = Join-Path $out "index.json"
$index = @()
if (Test-Path $indexPath) { $index = @(Get-Content $indexPath -Raw | ConvertFrom-Json | Where-Object { -not $_.file.StartsWith("word_") }) }
$all = @($index) + @($entries | ForEach-Object { [pscustomobject]$_ }) | Sort-Object file
[System.IO.File]::WriteAllText($indexPath, ($all | ConvertTo-Json -Depth 4) + "`n", (New-Object System.Text.UTF8Encoding $false))
"wrote $($entries.Count) Word fixtures to $out"
