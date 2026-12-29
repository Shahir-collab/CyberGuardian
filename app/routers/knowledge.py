"""Awareness, Cyber Hygiene, Scam Library, Scam of the Day, Quizzes, Privacy Assistant, Breach Check, and i18n routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.knowledge_base import I18N_STRINGS, PRIVACY_ASSISTANT_MODULES, THREAT_CATEGORIES_SEED
from app.models_db import AwarenessArticle, QuizQuestion, QuizResult, User
from app.schemas import BreachCheckRequest, QuizSubmitRequest
from app.security import get_optional_user
from app.services.breach_checker import check_identifier_breach

router = APIRouter(prefix="/api", tags=["Knowledge, Privacy & Multilingual"])


@router.get("/knowledge/overview")
def knowledge_overview(db: Session = Depends(get_db)):
    articles = db.query(AwarenessArticle).filter(AwarenessArticle.is_verified == True).all()  # noqa: E712
    return {
        "categories": THREAT_CATEGORIES_SEED,
        "hygiene_articles": [
            {
                "slug": a.slug, "title": a.title, "category": a.category, "summary": a.summary,
                "warning_signs": a.warning_signs, "prevention_steps": a.prevention_steps,
            }
            for a in articles if a.article_type == "hygiene"
        ],
        "scam_library": [
            {
                "slug": a.slug, "title": a.title, "category": a.category, "summary": a.summary,
                "how_it_operates": a.how_it_operates, "warning_signs": a.warning_signs,
                "case_study": a.case_study, "prevention_steps": a.prevention_steps,
                "reporting_guidance": a.reporting_guidance,
            }
            for a in articles if a.article_type in ("scam_library", "scam_of_the_day")
        ],
        "scam_of_the_day": [
            {
                "slug": a.slug, "title": a.title, "category": a.category, "summary": a.summary,
                "how_it_operates": a.how_it_operates, "warning_signs": a.warning_signs,
                "prevention_steps": a.prevention_steps, "verified": a.is_verified,
            }
            for a in articles if a.is_scam_of_the_day
        ],
        "identity_guides": [
            {
                "slug": a.slug, "title": a.title, "summary": a.summary,
                "warning_signs": a.warning_signs, "prevention_steps": a.prevention_steps,
            }
            for a in articles if a.article_type == "identity"
        ],
        "privacy_assistant": PRIVACY_ASSISTANT_MODULES,
    }


@router.get("/knowledge/quizzes")
def get_quizzes(topic: str = Query("all"), db: Session = Depends(get_db)):
    q = db.query(QuizQuestion).filter(QuizQuestion.is_active == True)  # noqa: E712
    if topic != "all":
        q = q.filter(QuizQuestion.topic == topic)
    rows = q.all()
    topics = sorted({r.topic for r in db.query(QuizQuestion).filter(QuizQuestion.is_active == True).all()})  # noqa: E712
    return {
        "topics": topics,
        "questions": [
            {
                "id": str(r.id),
                "topic": r.topic,
                "question_text": r.question_text,
                "options": r.options,
                "difficulty": r.difficulty,
            }
            for r in rows
        ],
    }


@router.post("/knowledge/quizzes/submit")
def submit_quiz(
    payload: QuizSubmitRequest,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
):
    q_query = db.query(QuizQuestion).filter(QuizQuestion.is_active == True)  # noqa: E712
    if payload.topic != "all":
        q_query = q_query.filter(QuizQuestion.topic == payload.topic)
    questions = q_query.all()
    if not questions:
        raise HTTPException(status_code=404, detail="No questions found for topic")

    score = 0
    breakdown = []
    for ques in questions:
        qid = str(ques.id)
        chosen = payload.answers.get(qid)
        is_correct = chosen == ques.correct_key
        if is_correct:
            score += 1
        breakdown.append({
            "question_id": qid,
            "topic": ques.topic,
            "chosen_key": chosen,
            "correct_key": ques.correct_key,
            "is_correct": is_correct,
            "explanation": ques.explanation,
        })

    total = len(questions)
    pct = round((score / total) * 100.0, 2)
    db.add(QuizResult(
        user_id=user.id if user else None,
        topic=payload.topic,
        score=score,
        total_questions=total,
        percentage=pct,
        answers=payload.answers,
    ))
    db.commit()

    return {"score": score, "total_questions": total, "percentage": pct, "breakdown": breakdown}


@router.post("/privacy/breach-check")
def privacy_breach_check(payload: BreachCheckRequest):
    """SRS 3.28: Check whether an identifier appears in breach advisories without requesting/storing passwords."""
    return check_identifier_breach(payload.identifier, payload.identifier_type)


@router.get("/i18n")
def list_languages():
    return {
        "supported": [{"code": k, "name": v["name"]} for k, v in I18N_STRINGS.items()],
        "bundles": I18N_STRINGS,
    }


@router.get("/i18n/{lang}")
def get_language_bundle(lang: str):
    bundle = I18N_STRINGS.get(lang.lower())
    if not bundle:
        raise HTTPException(status_code=404, detail=f"Language '{lang}' not supported")
    return {"code": lang.lower(), "strings": bundle}
