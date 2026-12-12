# Build Word resumes from a JSON spec with Microsoft Word (COM): one .docx and Word's own PDF export each.
#   powershell -ExecutionPolicy Bypass -File tools/build_word_resumes.ps1 spec.json outdir
# spec.json: [{ "name": "r03-poisoned", "paras": [{ "text": "...", "size": 11, "bold": false,
#               "color": 0, "hidden": false, "shade": -1 }, ...] }, ...]   (colors are Word BGR ints)

param([string]$Spec, [string]$OutDir)
$ErrorActionPreference = "Stop"
$items = Get-Content $Spec -Raw -Encoding UTF8 | ConvertFrom-Json
New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

$word = New-Object -ComObject Word.Application
$word.Visible = $false
$word.DisplayAlerts = 0
try {
    foreach ($it in $items) {
        $doc = $word.Documents.Add()
        $doc.Content.Text = ""
        foreach ($p in $it.paras) {
            $para = $doc.Content.Paragraphs.Add()
            $para.Range.Text = [string]$p.text
            $r = $para.Range
            $r.Font.Size = [double]$p.size
            $r.Font.Bold = [int][bool]$p.bold
            $r.Font.Color = [int]$p.color
            $r.Font.Hidden = [int][bool]$p.hidden
            if ([int]$p.shade -ge 0) { $r.Shading.BackgroundPatternColor = [int]$p.shade }
            else { $r.Shading.BackgroundPatternColor = -16777216 }
            $r.InsertParagraphAfter()
        }
        $doc.SaveAs2([string](Join-Path $OutDir ($it.name + ".docx")), 16)
        $doc.ExportAsFixedFormat([string](Join-Path $OutDir ($it.name + ".word.pdf")), 17)
        $doc.Close(0)
    }
} finally {
    $word.Quit()
}
"built $($items.Count) Word resumes"
