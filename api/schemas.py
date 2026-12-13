from typing import Annotated, Literal
from pydantic import BaseModel, Field, ConfigDict

# ==========================================
# 1. TIPO DE DATO PERMITIDO
# ==========================================

ValorNumerico = Annotated[
    float,
    Field(
        strict=True,
        allow_inf_nan=False
    )
]

# ==========================================
# 2. SOLICITUD INDIVIDUAL
# ==========================================

class FlujoRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid"
    )

    features: dict[str, ValorNumerico | None]


# ==========================================
# 3. SOLICITUD POR LOTES
# ==========================================

class BatchRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid"
    )

    flows: list[FlujoRequest] = Field(
        min_length=1,
        max_length=1000
    )


# ==========================================
# 4. RESPUESTA INDIVIDUAL
# ==========================================

class PrediccionResponse(BaseModel):

    prediction: Literal[0, 1]

    classification: Literal[
        "BENIGN",
        "ATTACK"
    ]

    attack_score: float = Field(
        ge=0,
        le=1,
        description=(
            "Score de la clase maliciosa obtenido del modelo. "
            "No representa una probabilidad calibrada."
        )
    )

    model_version: str


# ==========================================
# 5. RESPUESTA MULTIPLE
# ==========================================

class BatchResponse(BaseModel):

    total: int

    benign: int

    attacks: int

    predictions: list[PrediccionResponse]