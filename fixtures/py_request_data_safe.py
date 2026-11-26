@app.post("/lookup")
async def lookup(request):
    payload = request.data
    identifier = int(payload)
    return await db.execute("SELECT * FROM users WHERE id=?", (identifier,))
