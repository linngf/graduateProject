import uvicorn

from backend.main import app


if __name__ == "__main__":
    print("启动后在浏览器打开：http://127.0.0.1:8001")
    uvicorn.run(app, host="127.0.0.1", port=8001)
