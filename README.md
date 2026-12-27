# Buglyth

Buglyth is a code-review dashboard with a FastAPI backend and a Python
analysis pipeline.

## Run locally

Install the backend dependencies and start the app from the repository root:

```powershell
python -m pip install -r codesentinel/backend/requirements.txt
python -m uvicorn codesentinel.backend.app.api:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000/>.

## Deploy to Render

The root `render.yaml` configures a Python web service. Connect this repository
to Render and create a Blueprint from it to deploy the site.

The current authentication and account storage are in-memory and intended for
demonstration only. Do not use real credentials or treat this deployment as a
production service.
