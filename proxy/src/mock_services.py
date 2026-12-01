import asyncio

from fastapi import FastAPI, Response

from contracts import ChatRequest, DecisionRequest, DecisionResponse

engine = FastAPI()
receiver = FastAPI()


@engine.post("/decisions")
async def decide(request: DecisionRequest):
    if request.prompt == "demo-timeout":
        await asyncio.sleep(5)
    if request.prompt == "demo-invalid-decision":
        return {"action": "PENDING", "reason_code": "demo_invalid"}
    if request.prompt == "demo-invalid-mask":
        return {"action": "MASK", "reason_code": "demo_invalid_mask"}
    if request.prompt == "demo-mask":
        return DecisionResponse(
            action="MASK", reason_code="demo_mask", masked_prompt="[마스킹됨]"
        )
    if request.prompt == "demo-block":
        return DecisionResponse(action="BLOCK", reason_code="demo_block")
    if request.prompt == "demo-hold":
        return DecisionResponse(
            action="HOLD", reason_code="mask_attempt_limit_reached"
        ).model_dump(exclude_none=True)
    return DecisionResponse(action="ALLOW", reason_code="demo_allow")


@receiver.post("/chat")
async def receive(request: ChatRequest, response: Response):
    response.headers["X-Demo-Receiver"] = "1"
    return {"received": request.prompt}
