import totally_fake_pkg_xyz
from fastapi import FastAPI

app = FastAPI()

API_KEY = "AKIAZ3MQ7XK9PLTR4WVB"


def run(user_input):
    return eval(user_input)


def average(numbers):
    return sum(numbers) / len(numbers)


def read_report(filename):
    with open("/var/reports/" + filename) as f:
        return f.read()


def check_password(password, stored_password):
    return password == stored_password


@app.delete("/users/{user_id}")
def delete_user(user_id: int):
    users.pop(user_id)
    return {"deleted": user_id}