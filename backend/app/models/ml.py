"""
ML & Recommendation Pydantic Models
"""

from pydantic import BaseModel, Field, field_validator
from typing import List, Optional
import re


class RecommendationRequest(BaseModel):
    """Skill recommendation request"""
    targetRole: str = Field(..., min_length=1)
    knownSkills: List[str] = []
    learningSpeed: str = Field(default="medium", pattern="^(slow|medium|fast)$")
    algorithm: str = Field(default="linucb", pattern="^(linucb|thompson|neural|hybrid)$")


class RecommendationResponse(BaseModel):
    """Skill recommendation response"""
    skill: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    algorithm: str
    message: str


class ResumeUploadResponse(BaseModel):
    """Resume analysis response"""
    skills_found: List[str]
    total_skills: int
    learning_speed: str
    message: str


class GitHubAnalysisRequest(BaseModel):
    """GitHub analysis request"""
    learner_id: Optional[int] = None
    github_username: str = Field(..., min_length=1)

    @field_validator("github_username", mode="before")
    @classmethod
    def normalize_github_username(cls, v: str) -> str:
        if v is None:
            return v
        s = str(v).strip().lstrip("@")
        if not s:
            return s
        low = s.lower()
        if "github.com" in low:
            m = re.search(r"github\.com/(?:orgs/)?([^/?#]+)", s, re.I)
            if m:
                return m.group(1).strip()
        return s.split("/")[-1].split("?")[0].strip()


class GitHubAnalysisResponse(BaseModel):
    """GitHub analysis response"""
    skills_found: List[str]
    total_skills: int = Field(default=0, ge=0)
    activity_score: int = Field(..., ge=0, le=100)
    message: str
