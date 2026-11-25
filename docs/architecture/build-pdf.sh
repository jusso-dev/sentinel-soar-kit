#!/usr/bin/env bash
# Builds docs/architecture.pdf, docs/extending.pdf, docs/threat-model.pdf, samples/phishing-starter/DESIGN.pdf and docs/architecture-diagrams.pdf from the markdown and the PNGs in docs/architecture/img.
# Needs pandoc and weasyprint (brew install pandoc weasyprint). Run render.py first if the diagrams changed.
set -euo pipefail
cd "$(dirname "$0")/.."
pandoc architecture.md \
  --from gfm --to html5 --standalone \
  --metadata title="Sentinel SOAR kit: architecture" --metadata pagetitle="Sentinel SOAR kit: architecture" \
  --variable title="" \
  --css architecture/pdf.css --embed-resources --resource-path=. \
  --output architecture/.architecture.html
weasyprint --base-url . architecture/.architecture.html architecture.pdf
rm -f architecture/.architecture.html

# Extending guide, same style.
pandoc extending.md \
  --from gfm --to html5 --standalone \
  --metadata title="Sentinel SOAR kit: extending" --metadata pagetitle="Sentinel SOAR kit: extending" \
  --variable title="" \
  --css architecture/pdf.css --embed-resources --resource-path=. \
  --output architecture/.extending.html
weasyprint --base-url . architecture/.extending.html extending.pdf
rm -f architecture/.extending.html

# Threat model, same style.
pandoc threat-model.md \
  --from gfm --to html5 --standalone \
  --metadata title="Sentinel SOAR kit: threat model" --metadata pagetitle="Sentinel SOAR kit: threat model" \
  --variable title="" \
  --css architecture/pdf.css --embed-resources --resource-path=. \
  --output architecture/.threat-model.html
weasyprint --base-url . architecture/.threat-model.html threat-model.pdf
rm -f architecture/.threat-model.html

# Phishing starter design, same style. Its images are relative to samples/phishing-starter.
pandoc ../samples/phishing-starter/DESIGN.md \
  --from gfm --to html5 --standalone \
  --metadata title="Sentinel SOAR kit: phishing starter" --metadata pagetitle="Sentinel SOAR kit: phishing starter" \
  --variable title="" \
  --css architecture/pdf.css --embed-resources --resource-path=../samples/phishing-starter \
  --output architecture/.starter.html
weasyprint --base-url . architecture/.starter.html ../samples/phishing-starter/DESIGN.pdf
rm -f architecture/.starter.html

# Diagram atlas: one diagram per landscape A3 page, titled, at full size.
{
  echo '<!doctype html><html><head><meta charset="utf-8"><title>Sentinel SOAR kit: architecture diagrams</title><style>'
  echo '@page { size: A3 landscape; margin: 10mm; @bottom-center { content: "Sentinel SOAR kit: architecture diagrams  ·  page " counter(page) " of " counter(pages); font: 8pt Helvetica, sans-serif; color: #6b7280; } }'
  echo 'body { font-family: Helvetica, Arial, sans-serif; margin: 0; } section { page-break-after: always; height: 265mm; display: flex; flex-direction: column; }'
  echo 'h1 { font-size: 13pt; color: #0b3d75; margin: 0 0 4mm; } img { max-width: 100%; max-height: 252mm; margin: auto; display: block; object-fit: contain; }'
  echo '</style></head><body>'
  for f in architecture/img/*.png; do
    name=$(basename "$f" .png)
    echo "<section><h1>${name//-/ }</h1><img src=\"$f\"></section>"
  done
  echo '</body></html>'
} > architecture/.diagrams.html
weasyprint --base-url . architecture/.diagrams.html architecture-diagrams.pdf
rm -f architecture/.diagrams.html
echo "Wrote docs/architecture.pdf, docs/extending.pdf, docs/threat-model.pdf, samples/phishing-starter/DESIGN.pdf and docs/architecture-diagrams.pdf"
