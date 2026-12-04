import hashlib
import json
import os
import sys
import time
import uuid
import requests
from typing import Dict, Any, List, Optional, Tuple

_EXP_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "experimental")
if _EXP_DIR not in sys.path:
    sys.path.insert(0, _EXP_DIR)
from council_contracts import (
    ReceiptEnvelope, RouteAttestationReceipt, ModelQualificationReceipt,
    PaidBudgetReservationReceipt, PacketSensitivityReceipt, ModelInvocationReceipt,
    QualificationProbeInvocationReceipt, DeadLetterRecord,
    ResponseSchemaValidationReceipt
)
from dead_letter_queue import DeadLetterQueue
from log_derived_context_engine import LogDerivedContextEngine, LogReconstructionDesyncError
from council_verifier import CouncilReceiptVerifier, VerificationError
from semantic_ast_cache import SemanticASTCache
from prompt_config_registry import (
    PromptConfigRegistry,
    PromptConfigVersionRecord,
    normalize_system_prompt,
    sha256_text,
)

try:
    from privacy_orchestrator import (
        LocalPrivacyOrchestrator,
        PrivacyLeakViolationError,
        PrivacyOrchestrationReceipt,
        PrivacySanitizationRecord,
        HEALTHCARE_PII_PATTERNS,
        STRICT_LOCAL_PATH_REGEX,
    )
    from external_a2a_adapter import (
        PHI_PII_REGEX,
        PRIVATE_KEY_REGEX,
    )
except ImportError:
    from .privacy_orchestrator import (
        LocalPrivacyOrchestrator,
        PrivacyLeakViolationError,
        PrivacyOrchestrationReceipt,
        PrivacySanitizationRecord,
        HEALTHCARE_PII_PATTERNS,
        STRICT_LOCAL_PATH_REGEX,
    )
    from .external_a2a_adapter import (
        PHI_PII_REGEX,
        PRIVATE_KEY_REGEX,
    )

class TokenBucketRateLimiter:
    def __init__(self, requests_per_minute: float = 60.0, burst_limit: int = 5):
        self.rate = requests_per_minute / 60.0
        self.capacity = burst_limit
        self.tokens = float(burst_limit)
        self.last_update = time.time()

    def acquire(self) -> bool:
        now = time.time()
        elapsed = now - self.last_update
        self.last_update = now
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False

class CircuitBreaker:
    def __init__(self, failure_threshold: int = 3, reset_timeout_sec: float = 30.0):
        self.threshold = failure_threshold
        self.reset_timeout = reset_timeout_sec
        self.consecutive_failures = 0
        self.last_failure_time = 0.0
        self.state = "CLOSED"  # CLOSED, OPEN, HALF_OPEN

    def record_success(self):
        self.consecutive_failures = 0
        self.state = "CLOSED"

    def record_failure(self):
        self.consecutive_failures += 1
        self.last_failure_time = time.time()
        if self.consecutive_failures >= self.threshold:
            self.state = "OPEN"

    def can_attempt(self) -> bool:
        if self.state == "CLOSED":
            return True
        elif self.state == "OPEN":
            if time.time() - self.last_failure_time >= self.reset_timeout:
                self.state = "HALF_OPEN"
                return True
            return False
        elif self.state == "HALF_OPEN":
            return True
        return False


class ResponseSchemaViolationError(Exception):
    """Raised when a model response fails structured output schema validation."""


class ResponseSchemaValidator:
    """
    Validates model responses against a declared JSON schema specification.

    Enforcement levels:
    - JSON parsability: always enforced
    - Required field presence: enforced when schema declares required_fields
    - Type conformance: enforced when schema declares field_types
    - Extra field policy: REJECT (fail-closed), WARN (log), ALLOW (passthrough)

    Schema format (extension of OpenAI response_format):
    {
        "type": "json_object",
        "schema": {
            "required_fields": ["field_a", "field_b"],
            "field_types": {"field_a": "bool", "field_b": "str"},
            "extra_fields_policy": "REJECT"  // or "WARN" or "ALLOW"
        }
    }

    When response_format is just {"type": "json_object"} with no schema key,
    only JSON parsability is enforced.
    """

    TYPE_MAP = {
        "str": str,
        "string": str,
        "int": int,
        "integer": int,
        "float": (int, float),
        "number": (int, float),
        "bool": bool,
        "boolean": bool,
        "list": list,
        "array": list,
        "dict": dict,
        "object": dict,
    }

    @classmethod
    def validate(
        cls,
        raw_response: str,
        response_format: Optional[Dict[str, Any]],
        model_slug: str,
        route_id: str,
    ) -> Tuple[ResponseSchemaValidationReceipt, Dict[str, Any]]:
        """
        Validate raw_response against the declared response_format.

        Returns (receipt, parsed_dict) on success.
        Raises ResponseSchemaViolationError on validation failure.
        """
        resp_hash = hashlib.sha256(raw_response.encode("utf-8")).hexdigest()
        fmt = response_format or {}
        schema = fmt.get("schema", {})
        required_fields = schema.get("required_fields", [])
        field_types = schema.get("field_types", {})
        extra_policy = schema.get("extra_fields_policy", "ALLOW")

        # Gate 1: JSON parsability
        try:
            parsed = json.loads(raw_response)
            is_valid_json = True
        except (json.JSONDecodeError, ValueError):
            is_valid_json = False
            parsed = {}

        if not is_valid_json:
            receipt = ResponseSchemaValidationReceipt(
                invocation_model_slug=model_slug,
                invocation_route_id=route_id,
                response_payload_sha256=resp_hash,
                declared_response_format=fmt,
                validation_passed=False,
                is_valid_json=False,
                required_fields_present=False,
                required_fields=required_fields,
                missing_fields=required_fields,
                type_mismatches=[],
                extra_fields=[],
                extra_fields_policy=extra_policy,
            )
            raise ResponseSchemaViolationError(
                f"Response from '{model_slug}' on route '{route_id}' is not valid JSON. "
                f"Sealed validation receipt: {resp_hash[:16]}"
            )

        if not isinstance(parsed, dict):
            receipt = ResponseSchemaValidationReceipt(
                invocation_model_slug=model_slug,
                invocation_route_id=route_id,
                response_payload_sha256=resp_hash,
                declared_response_format=fmt,
                validation_passed=False,
                is_valid_json=True,
                required_fields_present=False,
                required_fields=required_fields,
                missing_fields=required_fields,
                type_mismatches=["root: expected object/dict, got " + type(parsed).__name__],
                extra_fields=[],
                extra_fields_policy=extra_policy,
            )
            raise ResponseSchemaViolationError(
                f"Response from '{model_slug}' is JSON but not an object (got {type(parsed).__name__}). "
                f"Sealed validation receipt: {resp_hash[:16]}"
            )

        # Gate 2: Required fields
        missing = [f for f in required_fields if f not in parsed]
        required_present = len(missing) == 0

        # Gate 3: Type conformance
        type_mismatches = []
        for field_name, expected_type_str in field_types.items():
            if field_name not in parsed:
                continue  # missing fields handled by Gate 2
            expected_type = cls.TYPE_MAP.get(expected_type_str.lower())
            if expected_type is None:
                continue  # unknown type spec → skip
            if not isinstance(parsed[field_name], expected_type):
                actual_type = type(parsed[field_name]).__name__
                type_mismatches.append(
                    f"{field_name}: expected {expected_type_str}, got {actual_type}"
                )

        # Gate 4: Extra fields
        allowed_fields = set(required_fields) | set(field_types.keys())
        extra_fields = []
        if allowed_fields:  # only check if schema declares known fields
            extra_fields = [k for k in parsed.keys() if k not in allowed_fields]

        # Determine pass/fail
        violations = []
        if missing:
            violations.append(f"Missing required fields: {missing}")
        if type_mismatches:
            violations.append(f"Type mismatches: {type_mismatches}")
        if extra_fields and extra_policy == "REJECT":
            violations.append(f"Rejected extra fields: {extra_fields}")

        passed = len(violations) == 0

        receipt = ResponseSchemaValidationReceipt(
            invocation_model_slug=model_slug,
            invocation_route_id=route_id,
            response_payload_sha256=resp_hash,
            declared_response_format=fmt,
            validation_passed=passed,
            is_valid_json=True,
            required_fields_present=required_present,
            required_fields=required_fields,
            missing_fields=missing,
            type_mismatches=type_mismatches,
            extra_fields=extra_fields,
            extra_fields_policy=extra_policy,
        )

        if not passed:
            raise ResponseSchemaViolationError(
                f"Response from '{model_slug}' on route '{route_id}' failed schema validation: "
                f"{'; '.join(violations)}. Sealed validation receipt: {resp_hash[:16]}"
            )

        return receipt, parsed


class ModelGateway:
    """
    Fault-tolerant dispatch gateway managing:
    - Pure deterministic pre-dispatch verification (CouncilReceiptVerifier.verify_model_predispatch).
    - Log-derived wire-payload & route attestation context verification.
    - Token-bucket rate limiting and circuit breakers.
    - Automatic dead-letter recording on verification or invocation failure.
    """

    def __init__(
        self,
        dlq: Optional[DeadLetterQueue] = None,
        semantic_cache: Optional[SemanticASTCache] = None,
        prompt_registry: Optional[PromptConfigRegistry] = None,
        privacy_orchestrator: Optional[LocalPrivacyOrchestrator] = None
    ):
        self.dlq = dlq or DeadLetterQueue()
        self.semantic_cache = semantic_cache or SemanticASTCache()
        self.prompt_registry = prompt_registry
        self.privacy_orchestrator = privacy_orchestrator
        self.last_privacy_receipt: Optional[ReceiptEnvelope[PrivacyOrchestrationReceipt]] = None
        self.last_validation_receipt: Optional[ReceiptEnvelope[ResponseSchemaValidationReceipt]] = None
        self.rate_limiters: Dict[str, TokenBucketRateLimiter] = {}
        self.circuit_breakers: Dict[str, CircuitBreaker] = {}

    def resolve_prompt_config(
        self,
        prompt_id: Optional[str] = None,
        prompt_version: Optional[str] = None,
        prompt_registry: Optional[PromptConfigRegistry] = None,
        system_prompt: str = "",
        response_format: Optional[Dict[str, Any]] = None,
        tool_schemas: Optional[List[Dict[str, Any]]] = None,
        provider_parameters: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, Optional[Dict[str, Any]], Optional[List[Dict[str, Any]]], Optional[Dict[str, Any]], Optional[PromptConfigVersionRecord]]:
        if not prompt_id:
            return system_prompt, response_format, tool_schemas, provider_parameters, None

        registry = prompt_registry or self.prompt_registry
        if registry is None:
            raise ValueError(f"prompt_id '{prompt_id}' supplied but no PromptConfigRegistry provided")

        if prompt_version is not None:
            record = registry.get_version(prompt_id, prompt_version)
        else:
            record = registry.get_active(prompt_id)

        if system_prompt:
            norm_given = normalize_system_prompt(system_prompt)
            if sha256_text(norm_given) != record.normalized_system_prompt_sha256:
                raise VerificationError(
                    f"Given system_prompt does not match registered prompt hash for {prompt_id}@{record.version}"
                )
            effective_prompt = system_prompt
        else:
            effective_prompt = record.system_prompt

        return effective_prompt, response_format, tool_schemas, provider_parameters, record

    def _get_limiter(self, route_id: str) -> TokenBucketRateLimiter:
        if route_id not in self.rate_limiters:
            self.rate_limiters[route_id] = TokenBucketRateLimiter(requests_per_minute=120, burst_limit=10)
        return self.rate_limiters[route_id]

    def _get_breaker(self, route_id: str) -> CircuitBreaker:
        if route_id not in self.circuit_breakers:
            self.circuit_breakers[route_id] = CircuitBreaker(failure_threshold=3, reset_timeout_sec=20.0)
        return self.circuit_breakers[route_id]

    def _format_request(
        self,
        route_url: str,
        provider: str,
        model_slug: str,
        prompt_text: str,
        system_prompt: str = "",
        temperature: float = 0.1,
        max_tokens: int = 512,
        response_format: Optional[Dict[str, Any]] = None,
        tool_schemas: Optional[List[Dict[str, Any]]] = None,
        provider_parameters: Optional[Dict[str, Any]] = None
    ) -> Tuple[str, Dict[str, str], Dict[str, Any], str]:
        """
        Returns (target_url, headers, payload, protocol_type)
        protocol_type: "openai" or "ollama"
        """
        provider_lower = provider.lower()
        url_lower = route_url.lower()
        resp_fmt = response_format or {"type": "json_object"}
        extra_params = provider_parameters or {}

        # Check if OpenAI-compatible chat completion endpoint
        if (
            "chat/completions" in url_lower
            or "/v1" in url_lower
            or provider_lower in ["openai", "siliconflow", "openrouter", "groq", "stepfun", "z.ai", "minimax"]
        ):
            target_url = route_url
            if not target_url.endswith("/chat/completions") and "/v1" in target_url:
                target_url = target_url.rstrip("/") + "/chat/completions"
            elif not target_url.endswith("/chat/completions") and "/v1" not in target_url:
                target_url = target_url.rstrip("/") + "/v1/chat/completions"

            headers = {"Content-Type": "application/json"}
            api_key = os.environ.get(f"{provider_lower.upper()}_API_KEY") or os.environ.get("OPENAI_API_KEY")
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"

            messages = []
            if system_prompt:
                messages.append({"role": "system", "content": system_prompt})
            messages.append({"role": "user", "content": prompt_text})

            payload = {
                "model": model_slug,
                "messages": messages,
                "temperature": temperature,
                "response_format": resp_fmt
            }
            if max_tokens:
                payload["max_tokens"] = max_tokens
            if tool_schemas:
                payload["tools"] = tool_schemas
            if extra_params:
                for k, v in extra_params.items():
                    payload[k] = v

            return target_url, headers, payload, "openai"
        else:
            # Default to Ollama native generate endpoint
            target_url = route_url if route_url.endswith("/api/generate") else route_url.rstrip("/") + "/api/generate"
            headers = {"Content-Type": "application/json"}
            options = {"temperature": temperature, "num_predict": max_tokens}
            if extra_params:
                options.update(extra_params)

            full_prompt = f"System: {system_prompt}\n\n{prompt_text}" if system_prompt else prompt_text

            payload = {
                "model": model_slug,
                "prompt": full_prompt,
                "stream": False,
                "format": "json",
                "options": options
            }
            return target_url, headers, payload, "ollama"

    def _extract_response_text(self, resp_json: Dict[str, Any], protocol_type: str) -> str:
        if protocol_type == "openai":
            choices = resp_json.get("choices", [])
            if choices and isinstance(choices, list):
                msg = choices[0].get("message", {})
                return msg.get("content", "")
            return ""
        else:
            return resp_json.get("response", "")

    def _seal_invocation_receipt(
        self,
        model_slug: str,
        model_family: str,
        provider: str,
        route_id: str,
        route_env: ReceiptEnvelope[RouteAttestationReceipt],
        qual_env: ReceiptEnvelope[ModelQualificationReceipt],
        packet_env: ReceiptEnvelope[PacketSensitivityReceipt],
        budget_env: Optional[ReceiptEnvelope[PaidBudgetReservationReceipt]],
        request_payload_sha256: str,
        raw_response: str,
        prompt_text: str,
        latency_ms: float
    ) -> ReceiptEnvelope[ModelInvocationReceipt]:
        inv = ModelInvocationReceipt(
            packet_payload_sha256=packet_env.payload_sha256,
            route_attestation_payload_sha256=route_env.payload_sha256,
            qualification_payload_sha256=qual_env.payload_sha256,
            paid_budget_payload_sha256=budget_env.payload_sha256 if budget_env else None,
            model_slug=model_slug,
            model_family=model_family,
            provider=provider,
            route_id=route_id,
            request_payload_sha256=request_payload_sha256,
            response_payload_sha256=hashlib.sha256(raw_response.encode("utf-8")).hexdigest(),
            prompt_tokens=len(prompt_text) // 4,
            completion_tokens=len(raw_response) // 4,
            latency_ms=latency_ms,
            completed_at=time.time()
        )
        return ReceiptEnvelope.seal(inv)

    def dispatch_call(self, *args, **kwargs):
        """
        Backward-compatible adapter. New production callers should use
        invoke_with_resilience so the gateway boundary is visible at call sites.
        """
        return self.invoke_with_resilience(*args, **kwargs)

    def invoke_with_resilience(
        self,
        model_slug: str,
        model_family: str,
        provider: str,
        route_env: ReceiptEnvelope[RouteAttestationReceipt],
        qual_env: ReceiptEnvelope[ModelQualificationReceipt],
        packet_env: ReceiptEnvelope[PacketSensitivityReceipt],
        budget_env: Optional[ReceiptEnvelope[PaidBudgetReservationReceipt]],
        prompt_text: str,
        system_prompt: str = "",
        temperature: float = 0.1,
        max_tokens: int = 512,
        response_format: Optional[Dict[str, Any]] = None,
        tool_schemas: Optional[List[Dict[str, Any]]] = None,
        provider_parameters: Optional[Dict[str, Any]] = None,
        context_engine: Optional[LogDerivedContextEngine] = None,
        timeout_sec: float = 60.0,
        prompt_id: Optional[str] = None,
        prompt_version: Optional[str] = None,
        prompt_registry: Optional[PromptConfigRegistry] = None,
        max_schema_retries: int = 0
    ) -> Tuple[Optional[ReceiptEnvelope[ModelInvocationReceipt]], Optional[str]]:
        """
        Dispatches model request through:
        1. Mandatory context engine presence check.
        2. Prompt & Config Registry resolution (if prompt_id provided).
        3. Format request using attested route endpoint and provider.
        4. Context log-derived wire-payload & route verification (throws LogReconstructionDesyncError).
        5. Pure deterministic pre-dispatch verification gate (throws VerificationError).
        6. Circuit breaker & rate limiter checks.
        7. Network HTTP dispatch.
        8. Model invocation receipt sealing.
        """
        if context_engine is None:
            raise ValueError(
                "Mandatory LogDerivedContextEngine must be supplied for model dispatch to guarantee append-only provenance."
            )

        if budget_env is not None and budget_env.payload.reserved_cost_usd > 0.50:
            raise ValueError(f"Projected spend of ${budget_env.payload.reserved_cost_usd} crosses the strict $0.50 per query limit.")

        # Step 0: Resolve & verify registered prompt config if specified
        system_prompt, response_format, tool_schemas, provider_parameters, _ = self.resolve_prompt_config(
            prompt_id=prompt_id,
            prompt_version=prompt_version,
            prompt_registry=prompt_registry,
            system_prompt=system_prompt,
            response_format=response_format,
            tool_schemas=tool_schemas,
            provider_parameters=provider_parameters,
        )

        route = route_env.payload
        route_id = route.route_id

        # Step 1: Format Request per Protocol using attested route parameters
        target_url, headers, payload, protocol_type = self._format_request(
            route.endpoint_url,
            route.provider_name,
            model_slug,
            prompt_text,
            system_prompt=system_prompt,
            temperature=temperature,
            max_tokens=max_tokens,
            response_format=response_format,
            tool_schemas=tool_schemas,
            provider_parameters=provider_parameters
        )

        # Step 2: Context Log-Derived Wire-Payload & Route Attestation Guard
        try:
            context_engine.verify_and_guard_dispatch(
                actual_wire_payload=payload,
                route_env=route_env,
                protocol_type=protocol_type,
                raise_on_desync=True
            )
        except LogReconstructionDesyncError as desync_err:
            self._get_breaker(route_id).record_failure()
            self.dlq.record_failure(model_slug, "SCHEMA_VIOLATION", prompt_text, str(desync_err))
            raise desync_err

        # Step 3: Pure Deterministic Pre-Dispatch Verification Gate (CouncilReceiptVerifier)
        try:
            CouncilReceiptVerifier.verify_model_predispatch(
                route_env=route_env,
                packet_env=packet_env,
                qual_env=qual_env,
                budget_env=budget_env,
                model_slug=model_slug,
                model_family=model_family,
                provider=provider
            )
        except VerificationError as v_err:
            self._get_breaker(route_id).record_failure()
            self.dlq.record_failure(model_slug, "ROUTE_DENIED", prompt_text, str(v_err))
            raise v_err

        req_hash = hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()

        # Step 4: Semantic / AST Cache Check
        cache_hit = self.semantic_cache.lookup(
            model_slug=model_slug,
            provider=provider,
            route_id=route_id,
            system_prompt=system_prompt,
            prompt_text=prompt_text,
            sensitivity_tier=packet_env.payload.sensitivity_tier,
            response_format=response_format,
            tool_schemas=tool_schemas,
            provider_parameters=provider_parameters
        )
        if cache_hit:
            raw_resp = cache_hit.entry.response_text
            if response_format is not None:
                val_receipt, _ = ResponseSchemaValidator.validate(
                    raw_response=raw_resp,
                    response_format=response_format,
                    model_slug=model_slug,
                    route_id=route_id,
                )
                self.last_validation_receipt = ReceiptEnvelope.seal(val_receipt)
            else:
                self.last_validation_receipt = None
            inv_env = self._seal_invocation_receipt(
                model_slug=model_slug,
                model_family=model_family,
                provider=provider,
                route_id=route_id,
                route_env=route_env,
                qual_env=qual_env,
                packet_env=packet_env,
                budget_env=budget_env,
                request_payload_sha256=req_hash,
                raw_response=raw_resp,
                prompt_text=prompt_text,
                latency_ms=0.0
            )
            return inv_env, raw_resp

        # Step 5: Circuit Breaker & Rate Limiter Checks
        limiter = self._get_limiter(route_id)
        breaker = self._get_breaker(route_id)

        if not breaker.can_attempt():
            err_msg = f"Circuit breaker OPEN for route '{route_id}'"
            self.dlq.record_failure(model_slug, "ROUTE_DENIED", prompt_text, err_msg)
            return None, err_msg

        if not limiter.acquire():
            err_msg = f"Rate limit exceeded on route '{route_id}' (429 Backpressure)"
            self.dlq.record_failure(model_slug, "TIMEOUT", prompt_text, err_msg)
            return None, err_msg

        # Step 5.5: Loopback IP validation for LOCAL_ONLY_VERIFIED
        import urllib.parse
        if route.compliance_tier == "LOCAL_ONLY_VERIFIED":
            parsed_url = urllib.parse.urlparse(target_url)
            host = parsed_url.hostname
            if host not in ["localhost", "127.0.0.1", "::1"]:
                err_msg = f"LOCAL_ONLY_VERIFIED route must use loopback address, got {host}"
                self.dlq.record_failure(model_slug, "ROUTE_DENIED", prompt_text, err_msg)
                return None, err_msg

        # Step 5.6: Zero-Leak Egress Gate for external cloud or non-loopback routes
        if route.compliance_tier != "LOCAL_ONLY_VERIFIED":
            wire_str = json.dumps(payload)
            for pattern in HEALTHCARE_PII_PATTERNS:
                if pattern.search(wire_str):
                    err_msg = f"RULE-PHI-001 VIOLATION: Unmasked healthcare PII pattern detected in outbound wire payload for route '{route_id}'"
                    breaker.record_failure()
                    self.dlq.record_failure(model_slug, "SCHEMA_VIOLATION", prompt_text, err_msg)
                    raise PrivacyLeakViolationError(err_msg)
            if PHI_PII_REGEX.search(wire_str):
                err_msg = f"RULE-PHI-001 VIOLATION: Unmasked PHI/PII detected in outbound wire payload for route '{route_id}'"
                breaker.record_failure()
                self.dlq.record_failure(model_slug, "SCHEMA_VIOLATION", prompt_text, err_msg)
                raise PrivacyLeakViolationError(err_msg)
            if PRIVATE_KEY_REGEX.search(wire_str):
                err_msg = f"SECURITY VIOLATION: Secret or credential detected in outbound wire payload for route '{route_id}'"
                breaker.record_failure()
                self.dlq.record_failure(model_slug, "SCHEMA_VIOLATION", prompt_text, err_msg)
                raise PrivacyLeakViolationError(err_msg)

        # Step 6: Network HTTP Call (with bounded structured-output validation retries)
        t0 = time.perf_counter()
        bounded_retries = max(0, min(int(max_schema_retries), 3))
        retry_errors: List[str] = []

        try:
            raw_resp = ""
            for attempt_idx in range(bounded_retries + 1):
                res = requests.post(
                    target_url,
                    headers=headers,
                    json=payload,
                    timeout=timeout_sec,
                    allow_redirects=False,
                    proxies={"http": "", "https": ""}
                )
                res.raise_for_status()
                raw_resp = self._extract_response_text(res.json(), protocol_type)

                # Step 6.5: Response Schema Validation Gate
                if response_format is not None:
                    try:
                        val_receipt, _ = ResponseSchemaValidator.validate(
                            raw_response=raw_resp,
                            response_format=response_format,
                            model_slug=model_slug,
                            route_id=route_id,
                        )
                        self.last_validation_receipt = ReceiptEnvelope.seal(val_receipt)
                        self.last_schema_retry_record = {
                            "model_slug": model_slug,
                            "route_id": route_id,
                            "attempt_count": attempt_idx + 1,
                            "max_retries": bounded_retries,
                            "retry_errors": list(retry_errors),
                            "succeeded": True,
                        }
                        break
                    except ResponseSchemaViolationError as val_err:
                        retry_errors.append(str(val_err))
                        if attempt_idx >= bounded_retries:
                            self.last_schema_retry_record = {
                                "model_slug": model_slug,
                                "route_id": route_id,
                                "attempt_count": attempt_idx + 1,
                                "max_retries": bounded_retries,
                                "retry_errors": list(retry_errors),
                                "succeeded": False,
                            }
                            raise val_err
                else:
                    self.last_validation_receipt = None
                    self.last_schema_retry_record = None
                    break

            latency = round((time.perf_counter() - t0) * 1000.0, 2)

            breaker.record_success()
            self.semantic_cache.store(
                model_slug=model_slug,
                provider=provider,
                route_id=route_id,
                system_prompt=system_prompt,
                prompt_text=prompt_text,
                sensitivity_tier=packet_env.payload.sensitivity_tier,
                response_text=raw_resp,
                response_format=response_format,
                tool_schemas=tool_schemas,
                provider_parameters=provider_parameters,
                metadata={"source": "model_gateway.invoke_with_resilience"}
            )

            return self._seal_invocation_receipt(
                model_slug=model_slug,
                model_family=model_family,
                provider=provider,
                route_id=route_id,
                route_env=route_env,
                qual_env=qual_env,
                packet_env=packet_env,
                budget_env=budget_env,
                request_payload_sha256=req_hash,
                raw_response=raw_resp,
                prompt_text=prompt_text,
                latency_ms=latency
            ), raw_resp

        except ResponseSchemaViolationError as schema_err:
            breaker.record_failure()
            self.dlq.record_failure(model_slug, "SCHEMA_VIOLATION", prompt_text, str(schema_err))
            raise schema_err
        except Exception as e:
            breaker.record_failure()
            err_msg = f"Invocation failed on '{route_id}': {str(e)}"
            self.dlq.record_failure(model_slug, "SCHEMA_VIOLATION", prompt_text, err_msg)
            return None, None

    def dispatch_qualification_probe(
        self,
        model_slug: str,
        model_family: str,
        provider: str,
        route_env: ReceiptEnvelope[RouteAttestationReceipt],
        prompt_text: str,
        system_prompt: str = "",
        temperature: float = 0.1,
        max_tokens: int = 512,
        context_engine: Optional[LogDerivedContextEngine] = None,
        timeout_sec: float = 60.0,
        prompt_id: Optional[str] = None,
        prompt_version: Optional[str] = None,
        prompt_registry: Optional[PromptConfigRegistry] = None
    ) -> Tuple[Optional[ReceiptEnvelope[QualificationProbeInvocationReceipt]], Optional[str]]:
        """
        Specialized bootstrap probe dispatch for model qualification and benchmark evaluation.
        Emits a distinct QualificationProbeInvocationReceipt that CANNOT enter a council vote.
        """
        route = route_env.payload
        CouncilReceiptVerifier.verify_route_attestation(route_env)

        system_prompt, _, _, _, _ = self.resolve_prompt_config(
            prompt_id=prompt_id,
            prompt_version=prompt_version,
            prompt_registry=prompt_registry,
            system_prompt=system_prompt,
        )

        target_url, headers, payload, protocol_type = self._format_request(
            route.endpoint_url,
            route.provider_name,
            model_slug,
            prompt_text,
            system_prompt=system_prompt,
            temperature=temperature,
            max_tokens=max_tokens
        )

        if context_engine is None:
            raise ValueError(
                "Mandatory LogDerivedContextEngine must be supplied for qualification probe dispatch."
            )

        try:
            context_engine.verify_and_guard_dispatch(
                actual_wire_payload=payload,
                route_env=route_env,
                protocol_type=protocol_type,
                raise_on_desync=True
            )
        except LogReconstructionDesyncError as desync_err:
            self._get_breaker(route.route_id).record_failure()
            self.dlq.record_failure(model_slug, "SCHEMA_VIOLATION", prompt_text, str(desync_err))
            raise desync_err

        # Loopback IP validation for LOCAL_ONLY_VERIFIED
        import urllib.parse
        if route.compliance_tier == "LOCAL_ONLY_VERIFIED":
            parsed_url = urllib.parse.urlparse(target_url)
            host = parsed_url.hostname
            if host not in ["localhost", "127.0.0.1", "::1"]:
                err_msg = f"LOCAL_ONLY_VERIFIED route must use loopback address, got {host}"
                self.dlq.record_failure(model_slug, "ROUTE_DENIED", prompt_text, err_msg)
                raise VerificationError(err_msg)

        req_hash = hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()
        try:
            res = requests.post(
                target_url, 
                headers=headers, 
                json=payload, 
                timeout=timeout_sec,
                allow_redirects=False,
                proxies={"http": "", "https": ""}
            )
            res.raise_for_status()
            raw_resp = self._extract_response_text(res.json(), protocol_type)
            completed_at = time.time()
            resp_hash = hashlib.sha256(raw_resp.encode("utf-8")).hexdigest()

            probe = QualificationProbeInvocationReceipt(
                route_attestation_payload_sha256=route_env.payload_sha256,
                model_slug=model_slug,
                model_family=model_family,
                provider=provider,
                route_id=route.route_id,
                request_payload_sha256=req_hash,
                response_payload_sha256=resp_hash,
                is_qualification_probe=True,
                completed_at=completed_at
            )
            return ReceiptEnvelope.seal(probe), raw_resp
        except Exception as e:
            return None, None

    def invoke_with_privacy(
        self,
        model_slug: str,
        model_family: str,
        provider: str,
        route_env: ReceiptEnvelope[RouteAttestationReceipt],
        qual_env: ReceiptEnvelope[ModelQualificationReceipt],
        packet_env: ReceiptEnvelope[PacketSensitivityReceipt],
        prompt_text: str,
        budget_env: Optional[ReceiptEnvelope[PaidBudgetReservationReceipt]] = None,
        system_prompt: str = "",
        temperature: float = 0.1,
        max_tokens: int = 512,
        response_format: Optional[Dict[str, Any]] = None,
        tool_schemas: Optional[List[Dict[str, Any]]] = None,
        provider_parameters: Optional[Dict[str, Any]] = None,
        context_engine: Optional[LogDerivedContextEngine] = None,
        timeout_sec: float = 60.0,
        prompt_id: Optional[str] = None,
        prompt_version: Optional[str] = None,
        prompt_registry: Optional[PromptConfigRegistry] = None,
        privacy_orchestrator: Optional[LocalPrivacyOrchestrator] = None,
    ) -> Tuple[Optional[ReceiptEnvelope[ModelInvocationReceipt]], Optional[str], Optional[ReceiptEnvelope[PrivacyOrchestrationReceipt]]]:
        """
        Orchestrates an inference query with local edge PII/PHI masking, zero-leak verification,
        dispatch through invoke_with_resilience, and response unmasking.
        Produces both a ModelInvocationReceipt and a PrivacyOrchestrationReceipt.
        """
        orch = privacy_orchestrator or self.privacy_orchestrator or LocalPrivacyOrchestrator(upstream_model_slug=model_slug)
        t0 = time.time()
        orig_sha = hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()

        # Step 1: Mask entities at the local edge
        masked_prompt, swapper, categories, raw_tokens = orch.extract_and_mask_entities(prompt_text)
        masked_sha = hashlib.sha256(masked_prompt.encode("utf-8")).hexdigest()

        # Step 2: Cryptographically verify zero-leak before dispatch
        orch.assert_zero_leak_egress(masked_prompt, raw_tokens)

        # Step 3: Ensure context engine has the masked prompt recorded
        if context_engine is not None:
            has_user_event = any(ev.event_type == "USER_INPUT" for ev in context_engine.event_log)
            if not has_user_event:
                context_engine.append_event("USER_INPUT", "user", {"content": masked_prompt})

        # Step 4: Dispatch through resilient gateway using masked prompt
        inv_env, raw_resp = self.invoke_with_resilience(
            model_slug=model_slug,
            model_family=model_family,
            provider=provider,
            route_env=route_env,
            qual_env=qual_env,
            packet_env=packet_env,
            budget_env=budget_env,
            prompt_text=masked_prompt,
            system_prompt=system_prompt,
            temperature=temperature,
            max_tokens=max_tokens,
            response_format=response_format,
            tool_schemas=tool_schemas,
            provider_parameters=provider_parameters,
            context_engine=context_engine,
            timeout_sec=timeout_sec,
            prompt_id=prompt_id,
            prompt_version=prompt_version,
            prompt_registry=prompt_registry,
        )

        if inv_env is None or raw_resp is None:
            return None, raw_resp, None

        # Step 5: Unmask the upstream response locally
        unmasked_resp = swapper.unmask(raw_resp)
        final_sha = hashlib.sha256(unmasked_resp.encode("utf-8")).hexdigest()

        t1 = time.time()
        duration_ms = round((t1 - t0) * 1000.0, 3)

        # Step 6: Seal PrivacyOrchestrationReceipt
        sanitization_record = PrivacySanitizationRecord(
            original_query_sha256=orig_sha,
            sanitized_query_sha256=masked_sha,
            redacted_entity_count=len(swapper.mapping),
            masked_categories=categories,
            zero_leak_verified=True,
            sanitized_at=t0,
        )

        priv_receipt = PrivacyOrchestrationReceipt(
            receipt_id=f"priv-orch-{uuid.uuid4().hex[:12]}",
            sanitization=sanitization_record,
            upstream_target_model=model_slug,
            tokens_masked=len(swapper.mapping),
            unmasked_occurrences=sum(raw_resp.count(p) for p in swapper.mapping.values()),
            outbound_payload_sha256=masked_sha,
            final_response_sha256=final_sha,
            duration_ms=duration_ms,
            created_at=t1,
        )
        priv_env = ReceiptEnvelope.seal(priv_receipt)
        self.last_privacy_receipt = priv_env

        return inv_env, unmasked_resp, priv_env

