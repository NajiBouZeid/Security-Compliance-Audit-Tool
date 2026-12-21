param([string]$Deck, [string]$OutDir, [string]$Slides = "")
New-Item -ItemType Directory -Force $OutDir | Out-Null
$pp = New-Object -ComObject PowerPoint.Application
try {
  $p = $pp.Presentations.Open($Deck, $true, $false, $false)
  $list = if ($Slides) { $Slides.Split(",") | ForEach-Object { [int]$_ } } else { 1..$p.Slides.Count }
  foreach ($i in $list) {
    $p.Slides.Item($i).Export((Join-Path $OutDir ("slide-{0:D2}.png" -f $i)), "PNG", 1600, 900)
  }
  "exported $($list.Count) of $($p.Slides.Count)"
  $p.Close()
} finally { $pp.Quit() }
