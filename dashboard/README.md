# goggles-ai dashboard

A local demo UI for the goggles-ai scan API. It shows a scanned input three ways: what a person sees, what the agent reads, and what goggles-ai passes on.

## Run

Start the API from the repository root:

```bash
uvicorn goggles_ai.api_server:app --port 8000
```

Then start the dashboard:

```bash
cd dashboard
npm install
npm run dev
```

Open http://localhost:5173. The dev server proxies API calls to port 8000.

## Views

- **Inspect** scans a URL, pasted content or a file, with the two policy switches the API accepts.
- **History** lists past scans and reopens any of them.
- **Metrics** summarises decisions, finding types and severities.
- **About** lists the detectors and the integration snippets.

## Limits

- Scan history lives in the API's memory. It holds the last 500 scans and is lost when the API restarts.
- The side-by-side view needs the original text, so it appears for pasted content and text files, not for URL or image scans.
- This is a single-user demo. There is no auth.

## Scripts

```bash
npm run lint
npm run build
```
