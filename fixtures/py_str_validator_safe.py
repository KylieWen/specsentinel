@app.get("/users/{user_id}")
async def find_user(user_id: str):
    identifier = int(user_id)
    return await db.execute("SELECT * FROM users WHERE id=?", (identifier,))
