import os
import pickle
import subprocess
import yaml
from fastapi import FastAPI

app = FastAPI()


@app.post("/tools/run")
async def run_tool(command: str):
    document = yaml.load(command)
    os.system(document)
    subprocess.run(document, shell=True)
    return {"ok": True}


@app.delete("/users/{user_id}")
async def delete_user(user_id: str):
    await database.users.delete(user_id)
    return {"deleted": user_id}
