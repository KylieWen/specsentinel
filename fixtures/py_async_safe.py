from fastapi import Depends, FastAPI

app = FastAPI()

@app.delete("/users/{user_id}")
async def delete_user(user_id: str, admin=Depends(require_admin)):
    await database.users.delete(user_id)
    return {"deleted": user_id}
