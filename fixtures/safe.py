import ast
import subprocess
from fastapi import Depends, FastAPI

app = FastAPI()


def require_admin(current_user):
    if not current_user.is_admin:
        raise PermissionError("admin required")
    return current_user


@app.post("/preview")
async def preview(expression: str):
    # literal_eval accepts data literals, not executable source.
    return {"value": ast.literal_eval(expression)}


@app.post("/tools/status")
async def status():
    return subprocess.run(["git", "status", "--short"], shell=False, check=True)


@app.delete("/users/{user_id}")
async def delete_user(user_id: int, admin=Depends(require_admin)):
    await database.users.delete(user_id)
    return {"deleted": user_id}
