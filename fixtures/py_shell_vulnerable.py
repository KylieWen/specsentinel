import subprocess

def status(user_path):
    return subprocess.run("git status " + user_path, shell=True)
