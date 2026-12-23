from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from app.core.settings import settings 
from app.core.logging import logger
from app.api.v1.router import api_router

app = FastAPI(
        title=settings.PROJECT_NAME,
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc"
    )

app.include_router(api_router)


@app.get("/reset-password", response_class=HTMLResponse)
def reset_password_page():
    return HTMLResponse(
        content="""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Reset password</title>
</head>
<body>
  <main>
    <h1>Reset your password</h1>
    <form id="reset-form">
      <label for="new-password">New password</label>
      <input id="new-password" name="new-password" type="password"
             minlength="8" autocomplete="new-password" required>
      <button type="submit">Update password</button>
    </form>
    <p id="status" role="status"></p>
  </main>
  <script>
    const form = document.getElementById("reset-form");
    const status = document.getElementById("status");
    const token = new URLSearchParams(location.hash.slice(1) || location.search).get("token");
    history.replaceState(null, "", location.pathname);

    if (!token) {
      status.textContent = "This reset link is invalid or expired.";
      form.querySelector("button").disabled = true;
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!token) return;

      try {
        const response = await fetch("/api/v1/auth/password-reset/confirm", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({
            token,
            new_password: document.getElementById("new-password").value
          })
        });
        if (response.ok) {
          status.textContent = "Password updated. You can now sign in.";
          form.reset();
        } else if (response.status === 400) {
          status.textContent = "This reset link is invalid or expired.";
        } else {
          status.textContent = "Could not update the password. Please try again.";
        }
      } catch {
        status.textContent = "Request failed. Check your connection and try again.";
      }
    });
  </script>
</body>
</html>""",
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


@app.get("/health")
def health_check():
    logger.info("helloooo")
    return {
        "status" : "ok",
        "environment" : settings.ENV
    }


