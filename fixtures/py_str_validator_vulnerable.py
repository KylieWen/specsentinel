@app.get("/users/{user_id}")
async def find_user(user_id: str):
    return await db.execute("SELECT * FROM users WHERE id=" + str(user_id))
