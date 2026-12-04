import json
import os

CACHE_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "data", "lookup_cache.json"
)

_cache = None


def _load():
    global _cache
    if _cache is None:
        try:
            with open(CACHE_FILE, "r", encoding="utf-8") as f:
                _cache = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            _cache = {}
    return _cache


def get(key):
    return _load().get(key)


def put(key, value):
    cache = _load()
    cache[key] = value
    os.makedirs(os.path.dirname(CACHE_FILE), exist_ok=True)
    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(cache, f)
