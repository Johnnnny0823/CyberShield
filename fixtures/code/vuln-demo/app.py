"""SYNTHETIC vulnerable demo app for CyberShield scanner tests. Never deploy. Contains intentional flaws."""
import os
import sqlite3
import subprocess

import yaml

# Intentionally fake credential pattern for secret-detection tests (not a real key).
GITHUB_TOKEN = "ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE1234"


def find_user(name):
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return cur.fetchall()


def ping(host):
    return subprocess.run("ping -c 1 " + host, shell=True)


def load(cfg):
    return yaml.load(cfg)


def cleanup():
    try:
        os.remove("tmp")
    except:
        pass
