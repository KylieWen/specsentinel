@app.post("/lookup")
async def lookup(request):
    payload = request.data
    return await db.execute("SELECT * FROM users WHERE id=" + payload)
