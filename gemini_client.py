"""
Production-Grade Gemini AI Client for Zenith IDS

Implements robust Gemini API integration with:
- Rate limiting (15 req/min free tier)
- Exponential backoff retry logic
- Fallback to local heuristics on API failure
- Structured JSON output parsing
- Request timeout handling

Author: Zenith Security Team
Version: 1.0.0
"""

import os
import json
import logging
import time
import asyncio
from typing import Dict, Optional, Any, List
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
import threading
from collections import deque

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Optional type fallbacks for environments without google.generativeai
try:
    # try a lightweight import to help static analysis when package is present
    from google.generativeai.types import HarmCategory, HarmBlockThreshold  # type: ignore
    _HAVE_GENAI_TYPES = True
except Exception:
    class HarmCategory:
        HARM_CATEGORY_UNSPECIFIED = 0

    class HarmBlockThreshold:
        BLOCK_NONE = 0

    _HAVE_GENAI_TYPES = False

class AttackSeverity(Enum):
    """Attack severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class PacketMetadata:
    """Packet information for classification."""
    protocol: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    flags: List[str] = field(default_factory=list)
    payload_size: int = 0
    packet_rate: float = 0.0
    timestamp: float = field(default_factory=time.time)
    
    def to_dict(self) -> Dict:
        """Convert to dictionary for API."""
        return {
            'protocol': self.protocol,
            'src_ip': self.src_ip,
            'dst_ip': self.dst_ip,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'flags': self.flags,
            'payload_size': self.payload_size,
            'packet_rate': self.packet_rate,
            'timestamp': datetime.fromtimestamp(self.timestamp).isoformat()
        }


@dataclass
class ClassificationResult:
    """Result from AI classification."""
    attack_type: str
    severity: AttackSeverity
    confidence: float
    reasoning: str
    recommendations: List[str] = field(default_factory=list)
    model_used: str = "gemini"
    
    def to_dict(self) -> Dict:
        """Convert to dictionary."""
        return {
            'attack_type': self.attack_type,
            'severity': self.severity.value,
            'confidence': self.confidence,
            'reasoning': self.reasoning,
            'recommendations': self.recommendations,
            'model_used': self.model_used
        }


class RateLimiter:
    """
    Rate limiter for API requests.
    Default: 15 requests per minute (free tier limit)
    """
    
    def __init__(self, max_requests: int = 15, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests = deque()
        self.lock = threading.Lock()
    
    def is_allowed(self) -> bool:
        """Check if request is allowed."""
        with self.lock:
            now = time.time()
            cutoff = now - self.window_seconds
            
            # Remove old requests outside window
            while self.requests and self.requests[0] < cutoff:
                self.requests.popleft()
            
            if len(self.requests) < self.max_requests:
                self.requests.append(now)
                return True
            return False
    
    def wait_if_needed(self) -> float:
        """Wait until a request is allowed. Returns wait time."""
        while not self.is_allowed():
            if self.requests:
                oldest = self.requests[0]
                wait_time = self.window_seconds - (time.time() - oldest) + 0.1
                if wait_time > 0:
                    logger.debug(f"Rate limit: waiting {wait_time:.2f}s")
                    time.sleep(min(wait_time, 1.0))
            else:
                break
        return 0.0


class LocalFallbackClassifier:
    """
    Fallback classifier using heuristic rules when API unavailable.
    Provides fast classification without external API calls.
    """
    
    @staticmethod
    def classify(metadata: PacketMetadata) -> ClassificationResult:
        """
        Classify using local heuristics.
        
        Args:
            metadata: Packet metadata
            
        Returns:
            Classification result
        """
        attack_type = "unknown"
        severity = AttackSeverity.INFO
        confidence = 0.3
        reasoning = "Fallback heuristic classification"
        recommendations = []
        
        # Rule 1: Port scan detection
        if metadata.packet_rate > 500 and len(metadata.flags) == 0:
            attack_type = "port_scan"
            severity = AttackSeverity.MEDIUM
            confidence = 0.65
            reasoning = "High packet rate with no flags indicates potential port scan"
            recommendations = ["Enable SYN cookies", "Implement rate limiting"]
        
        # Rule 2: SYN flood detection
        elif metadata.packet_rate > 5000 and "SYN" in metadata.flags:
            attack_type = "ddos_syn_flood"
            severity = AttackSeverity.CRITICAL
            confidence = 0.85
            reasoning = "Rapid SYN packets detected - potential SYN flood"
            recommendations = ["Block source IP", "Activate DDoS mitigation"]
        
        # Rule 3: Brute force detection (high port variability)
        elif metadata.dst_port == 22 and metadata.packet_rate > 10:
            attack_type = "brute_force"
            severity = AttackSeverity.HIGH
            confidence = 0.70
            reasoning = "Rapid login attempts on SSH port detected"
            recommendations = ["Enable MFA", "Implement login timeout"]
        
        # Rule 4: Malware indicators (unusual port + large payload)
        elif metadata.payload_size > 1500 and metadata.dst_port not in [80, 443, 25]:
            attack_type = "malware_communication"
            severity = AttackSeverity.HIGH
            confidence = 0.60
            reasoning = "Suspicious payload size and non-standard port combination"
            recommendations = ["Quarantine endpoint", "Analyze payload"]
        
        # Rule 5: Normal traffic
        else:
            attack_type = "benign"
            severity = AttackSeverity.INFO
            confidence = 0.85
            reasoning = "Traffic matches normal communication patterns"
            recommendations = []
        
        return ClassificationResult(
            attack_type=attack_type,
            severity=severity,
            confidence=confidence,
            reasoning=reasoning,
            recommendations=recommendations,
            model_used="fallback_heuristic"
        )


class GeminiAIClient:
    """
    Production-grade Gemini AI client with error handling and fallback.
    """
    
    # System prompt for attack classification
    SYSTEM_PROMPT = """You are an expert cybersecurity analyst specializing in network intrusion detection.
    
Analyze the provided packet metadata and determine:
1. Attack type (or 'benign' if normal traffic)
2. Severity level (critical, high, medium, low, info)
3. Confidence score (0.0 to 1.0)
4. Explanation of classification
5. Recommended actions

Respond in JSON format:
{
    "attack_type": "string",
    "severity": "string",
    "confidence": float,
    "reasoning": "string",
    "recommendations": ["string"]
}"""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: str = "gemini-1.5-flash",
        rate_limit: int = 15,
        timeout: int = 5,
        max_retries: int = 3
    ):
        """
        Initialize Gemini AI client.
        
        Args:
            api_key: Gemini API key (defaults to env var GEMINI_API_KEY)
            model: Model name to use
            rate_limit: Max requests per minute
            timeout: Request timeout in seconds
            max_retries: Max retry attempts on failure
        """
        self.api_key = api_key or os.getenv('GEMINI_API_KEY')
        self.model = model
        self.timeout = timeout
        self.max_retries = max_retries
        self.rate_limiter = RateLimiter(max_requests=rate_limit, window_seconds=60)
        self.fallback = LocalFallbackClassifier()
        
        self.request_count = 0
        self.error_count = 0
        self.fallback_count = 0
        self.last_error_time = None
        self.last_error_msg = None
        
        # Try to import Gemini SDK
        self.gemini_available = False
        try:
            import google.generativeai as genai
            self.genai = genai  
            if self.api_key:
                genai.configure(api_key=self.api_key)
                self.gemini_available = True
                logger.info("Gemini AI client initialized successfully")
            else:
                logger.warning("GEMINI_API_KEY not configured - using fallback mode")
        except ImportError:
            logger.warning("google-generativeai not installed - using fallback mode")
            self.genai = None
    
    def _build_classification_prompt(self, metadata: PacketMetadata) -> str:
        """Build prompt for packet classification."""
        return f"""Classify the following network packet based on traffic characteristics:

Packet Metadata:
{json.dumps(metadata.to_dict(), indent=2)}

Analysis Requirements:
1. Determine if this is a benign packet or indicates an attack
2. If attack, identify the attack type
3. Provide confidence score for your classification
4. List recommended security actions

Respond with JSON only."""

    async def classify_attack_async(
        self,
        metadata: PacketMetadata
    ) -> ClassificationResult:
        """
        Classify packet asynchronously.
        
        Args:
            metadata: Packet metadata
            
        Returns:
            Classification result
        """
        # Check rate limit
        self.rate_limiter.wait_if_needed()
        
        if not self.gemini_available or not self.api_key:
            logger.debug("Using fallback classification (Gemini unavailable)")
            self.fallback_count += 1
            return self.fallback.classify(metadata)
        
        # Attempt API call with retries
        for attempt in range(self.max_retries):
            try:
                result = await self._call_gemini_api(metadata)
                self.request_count += 1
                logger.info(
                    "Gemini classification: %s (confidence: %.2f)",
                    result.attack_type, result.confidence
                )
                return result
            
            except Exception as e:
                self.error_count += 1
                self.last_error_msg = str(e)
                self.last_error_time = datetime.now()
                
                logger.warning(
                    f"Gemini API error (attempt {attempt + 1}/{self.max_retries}): {e}"
                )
                
                if attempt < self.max_retries - 1:
                    # Exponential backoff
                    wait_time = 2 ** attempt
                    logger.debug(f"Retrying after {wait_time}s...")
                    await asyncio.sleep(wait_time)
                else:
                    logger.error("Max retries exceeded - falling back to heuristics")
                    self.fallback_count += 1
                    return self.fallback.classify(metadata)
        
        # Fallback on all retries failed
        self.fallback_count += 1
        return self.fallback.classify(metadata)
    
    async def _call_gemini_api(
        self,
        metadata: PacketMetadata
    ) -> ClassificationResult:
        """
        Call Gemini API for classification.
        
        Args:
            metadata: Packet metadata
            
        Returns:
            Classification result
            
        Raises:
            Exception: On API error
        """
        prompt = self._build_classification_prompt(metadata)
        
        try:
            # Create model instance
            model = self.genai.GenerativeModel(self.model)
            
            # Generate response with timeout
            response = await asyncio.wait_for(
                asyncio.to_thread(
                    model.generate_content,
                    prompt,
                    safety_settings=self._get_safety_settings()
                ),
                timeout=self.timeout
            )
            
            # Parse response
            result = self._parse_gemini_response(response.text)
            return result
        
        except asyncio.TimeoutError:
            raise Exception(f"API request timeout after {self.timeout}s")
        except Exception as e:
            raise Exception(f"Gemini API error: {str(e)}")
    
    def classify_attack(
        self,
        metadata: PacketMetadata
    ) -> ClassificationResult:
        """
        Synchronous wrapper for classification.
        
        Args:
            metadata: Packet metadata
            
        Returns:
            Classification result
        """
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                # Already in async context
                return asyncio.create_task(self.classify_attack_async(metadata))
            else:
                return loop.run_until_complete(self.classify_attack_async(metadata))
        except RuntimeError:
            # No event loop, create new one
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                return loop.run_until_complete(self.classify_attack_async(metadata))
            finally:
                loop.close()
    
    @staticmethod
    def _get_safety_settings() -> List[Dict]:
        """Get safety settings for Gemini API."""
        # Use locally-imported or stubbed types defined at module scope.
        try:
            return [
                {
                    "category": HarmCategory.HARM_CATEGORY_UNSPECIFIED,
                    "threshold": HarmBlockThreshold.BLOCK_NONE,
                },
            ]
        except Exception:
            return []
    
    @staticmethod
    def _parse_gemini_response(response_text: str) -> ClassificationResult:
        """
        Parse JSON response from Gemini.
        
        Args:
            response_text: Raw response text
            
        Returns:
            Classification result
            
        Raises:
            ValueError: If response invalid
        """
        try:
            # Extract JSON from response
            response_text = response_text.strip()
            
            # Try direct JSON parsing
            try:
                data = json.loads(response_text)
            except json.JSONDecodeError:
                # Try extracting JSON block
                start = response_text.find('{')
                end = response_text.rfind('}') + 1
                if start == -1 or end == 0:
                    raise ValueError("No JSON found in response")
                data = json.loads(response_text[start:end])
            
            # Validate required fields
            required_fields = ['attack_type', 'severity', 'confidence', 'reasoning']
            for field in required_fields:
                if field not in data:
                    raise ValueError(f"Missing required field: {field}")
            
            # Convert severity string to enum
            severity = AttackSeverity[data['severity'].upper()]
            
            # Validate confidence
            confidence = float(data['confidence'])
            if not 0.0 <= confidence <= 1.0:
                confidence = max(0.0, min(1.0, confidence))
            
            return ClassificationResult(
                attack_type=data['attack_type'],
                severity=severity,
                confidence=confidence,
                reasoning=data['reasoning'],
                recommendations=data.get('recommendations', []),
                model_used="gemini"
            )
        
        except Exception as e:
            logger.error(f"Failed to parse Gemini response: {e}")
            raise ValueError(f"Invalid API response: {str(e)}")
    
    def get_stats(self) -> Dict:
        """Get client statistics."""
        return {
            'total_requests': self.request_count,
            'error_count': self.error_count,
            'fallback_count': self.fallback_count,
            'last_error': self.last_error_msg,
            'last_error_time': self.last_error_time.isoformat() if self.last_error_time else None,
            'gemini_available': self.gemini_available,
            'api_key_configured': bool(self.api_key)
        }


# Example usage and testing
async def example_classification():
    """Example of using Gemini AI client."""
    client = GeminiAIClient()
    
    # Example packet metadata
    metadata = PacketMetadata(
        protocol="TCP",
        src_ip="192.168.1.50",
        dst_ip="192.168.1.100",
        src_port=52341,
        dst_port=22,
        flags=["SYN"],
        payload_size=40,
        packet_rate=100.0
    )
    
    # Classify
    result = await client.classify_attack_async(metadata)
    
    print("Classification Result:")
    print(json.dumps(result.to_dict(), indent=2))
    
    print("\nClient Statistics:")
    print(json.dumps(client.get_stats(), indent=2))


if __name__ == '__main__':
    # Run example
    asyncio.run(example_classification())
