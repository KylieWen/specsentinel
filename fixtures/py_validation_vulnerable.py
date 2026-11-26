from fastapi import FastAPI

app = FastAPI()

@app.get("/users/{user_id}")
async def find_user(user_id: str):
    return await database.execute("SELECT * FROM users WHERE id = " + user_id)
