# Security news collector

Reads CISA KEV and security news feeds every 30 minutes and saves text files in `docs/`.

- `docs/status.txt` - which sources worked, failed or look old
- `docs/new-1.txt` - items from the last 24 hours
- `docs/important-1.txt` - exploited or critical items from the last 14 days
  (chosen by keywords, so read the new list too)

## Setup (about 5 minutes, in a web browser)

1. On github.com create a new **public** repository, for example `security-news`,
   with "Add a README" ticked.
2. Add `collect.py`: "Add file" > "Upload files".
3. Add the workflow: "Add file" > "Create new file", type the name
   `.github/workflows/collect.yml` and paste the file contents.
4. Settings > Actions > General > Workflow permissions > "Read and write permissions".
5. Actions tab > "collect" > "Run workflow".
6. Open `docs/status.txt` and check which sources say OK.

## Note

GitHub can delay or skip scheduled runs. Always check the "Generated" time.
