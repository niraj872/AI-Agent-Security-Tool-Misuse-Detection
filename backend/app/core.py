from pydantic_settings import BaseSettings
class Settings(BaseSettings):
    app_name:str="AI Agent Security & Tool Misuse Detection"
    database_url:str="sqlite:///./sentinelagent.db"
    api_key:str="dev-only-change-me"
    cors_origins:str="http://localhost:5173"
settings=Settings()
