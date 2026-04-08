"""
Adaptive Threshold Management System for Zenith IDS

Provides dynamic threshold adjustment based on network baseline, attack type,
and multi-module confidence aggregation using Bayesian inference.

Author: Zenith Security Team
Version: 1.0.0
"""

import math
import json
import logging
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timedelta
from enum import Enum
from collections import defaultdict
import statistics

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class AttackType(Enum):
    """Enum for attack classification types."""
    PORT_SCAN = "port_scan"
    DDOS = "ddos"
    BRUTE_FORCE = "brute_force"
    MALWARE = "malware"
    ANOMALY = "anomaly"
    BENIGN = "benign"


@dataclass
class ModuleScore:
    """Score result from a detection module."""
    module_name: str
    confidence: float
    reasoning: str
    weight: float = 1.0

    def __post_init__(self):
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(f"Confidence must be between 0.0 and 1.0, got {self.confidence}")
        if not 0.0 <= self.weight <= 1.0:
            raise ValueError(f"Weight must be between 0.0 and 1.0, got {self.weight}")


@dataclass
class CompositeScore:
    """Result of composite scoring across all modules."""
    final_score: float
    is_anomaly: bool
    attack_type: Optional[AttackType]
    confidence_level: str  # LOW, MEDIUM, HIGH, CRITICAL
    breakdown: Dict[str, float]
    uncertainty: float  # Entropy measure
    recommendation: str


class BaselineTrafficProfile:
    """Maintains network baseline statistics for dynamic thresholding."""

    def __init__(self, lookback_hours: int = 24):
        self.lookback_hours = lookback_hours
        self.hourly_stats = defaultdict(lambda: {
            'avg_packet_rate': 0.0,
            'avg_port_diversity': 0.0,
            'avg_protocol_mix': {},
            'anomaly_scores': []
        })
        self.global_stats = {
            'packet_count': 0,
            'unique_flows': set(),
            'anomaly_incidents': 0
        }

    def update(self, traffic_snapshot: Dict) -> None:
        """Update baseline with new traffic observation."""
        hour = datetime.now().hour
        stats = self.hourly_stats[hour]

        # Rolling average calculation
        packet_rate = traffic_snapshot.get('packet_rate', 0.0)
        stats['avg_packet_rate'] = (
            0.9 * stats['avg_packet_rate'] + 0.1 * packet_rate
        )

        port_diversity = traffic_snapshot.get('port_diversity', 0.0)
        stats['avg_port_diversity'] = (
            0.9 * stats['avg_port_diversity'] + 0.1 * port_diversity
        )

        anomaly_score = traffic_snapshot.get('anomaly_score', 0.0)
        stats['anomaly_scores'].append(anomaly_score)
        if len(stats['anomaly_scores']) > 1000:
            stats['anomaly_scores'].pop(0)

        self.global_stats['packet_count'] += traffic_snapshot.get('packet_count', 0)

    def get_current_baseline(self) -> Dict:
        """Retrieve current baseline for current hour."""
        hour = datetime.now().hour
        return self.hourly_stats.get(hour, {})

    def get_statistical_summary(self) -> Dict:
        """Return statistical summary of all hours."""
        summary = {}
        for hour, stats in self.hourly_stats.items():
            if stats['anomaly_scores']:
                summary[hour] = {
                    'mean_anomaly': statistics.mean(stats['anomaly_scores']),
                    'stdev_anomaly': statistics.stdev(stats['anomaly_scores']) if len(stats['anomaly_scores']) > 1 else 0.0,
                    'avg_packet_rate': stats['avg_packet_rate'],
                    'avg_port_diversity': stats['avg_port_diversity']
                }
        return summary


class BayesianConfidenceAggregator:
    """
    Aggregates confidence scores from multiple modules using Bayesian inference.
    Handles weak signals and provides uncertainty quantification.
    """

    def __init__(self, prior_anomaly_rate: float = 0.01):
        self.prior_anomaly_rate = prior_anomaly_rate
        self.likelihood_ratios = {}

    def calculate_posterior(self, likelihood: float, prior: float) -> float:
        """
        Calculate posterior probability using Bayes' theorem.
        P(Anomaly|Evidence) = P(Evidence|Anomaly) * P(Anomaly) / P(Evidence)
        """
        if likelihood < 0.001:
            # Very weak signal
            return prior
        
        posterior = (likelihood * prior) / (
            likelihood * prior + (1 - likelihood) * (1 - prior)
        )
        return max(0.0, min(1.0, posterior))

    def combine_weak_signals(self, weak_scores: List[float]) -> float:
        """
        Combine multiple weak confidence scores using multiplicative approach.
        Amplifies combined effect of weak signals.
        """
        if not weak_scores:
            return 0.0
        
        # Product of odds approach
        combined_odds = 1.0
        for score in weak_scores:
            if 0.0 < score < 1.0:
                odds = score / (1 - score)
                combined_odds *= odds
        
        combined_confidence = combined_odds / (1 + combined_odds)
        return max(0.0, min(1.0, combined_confidence))

    def calculate_entropy(self, scores: Dict[str, float]) -> float:
        """
        Calculate Shannon entropy as uncertainty measure.
        High entropy = high uncertainty.
        """
        if not scores:
            return 0.0
        
        probabilities = list(scores.values())
        entropy = 0.0
        for p in probabilities:
            if 0.0 < p < 1.0:
                entropy -= p * math.log2(p) + (1 - p) * math.log2(1 - p)
        
        return entropy / len(scores) if scores else 0.0


class AdaptiveThresholdManager:
    """
    Main class for adaptive threshold management and composite scoring.
    Integrates all modules with weighted scoring and dynamic adjustment.
    """

    # Default module weights (should match config file)
    DEFAULT_WEIGHTS = {
        'BehavioralProfiler': 0.25,
        'AnomalyDetector': 0.30,
        'PredictiveAnalyzer': 0.20,
        'AdaptiveDefense': 0.15,
        'ForensicAnalyzer': 0.10
    }

    # Default thresholds by attack type
    DEFAULT_THRESHOLDS = {
        AttackType.PORT_SCAN: 0.70,
        AttackType.DDOS: 0.75,
        AttackType.BRUTE_FORCE: 0.65,
        AttackType.MALWARE: 0.80,
        AttackType.ANOMALY: 0.55,
        AttackType.BENIGN: 0.25
    }

    def __init__(self, config: Optional[Dict] = None, lookback_hours: int = 24):
        """
        Initialize threshold manager.
        
        Args:
            config: Configuration dictionary with weights and thresholds
            lookback_hours: Hours of baseline to maintain
        """
        self.config = config or {}
        self.weights = self.config.get('module_weights', self.DEFAULT_WEIGHTS)
        self.thresholds = self.config.get('attack_thresholds', self.DEFAULT_THRESHOLDS)
        self.baseline = BaselineTrafficProfile(lookback_hours)
        self.bayesian = BayesianConfidenceAggregator()
        
        logger.info("AdaptiveThresholdManager initialized with weights: %s", self.weights)

    def calculate_composite_score(
        self,
        module_scores: Dict[str, ModuleScore],
        attack_type: Optional[AttackType] = None,
        baseline_context: Optional[Dict] = None
    ) -> CompositeScore:
        """
        Calculate composite anomaly score from multiple detection modules.
        
        Args:
            module_scores: Dict mapping module names to ModuleScore objects
            attack_type: Suspected attack type (optional)
            baseline_context: Network baseline context for dynamic adjustment
            
        Returns:
            CompositeScore with final score, classification, and uncertainty
        """
        if not module_scores:
            raise ValueError("No module scores provided")

        # Normalize scores with module weights
        weighted_scores = {}
        weighted_sum = 0.0
        weight_total = 0.0

        for module_name, score in module_scores.items():
            weight = self.weights.get(module_name, 1.0)
            weighted_score = score.confidence * weight
            weighted_scores[module_name] = weighted_score
            weighted_sum += weighted_score
            weight_total += weight

        # Calculate base score
        base_score = weighted_sum / weight_total if weight_total > 0 else 0.0

        # Calculate uncertainty (entropy)
        uncertainty = self.bayesian.calculate_entropy(weighted_scores)

        # Adjust threshold dynamically based on baseline
        adjusted_threshold = self._adjust_threshold_dynamic(
            attack_type,
            baseline_context or self.baseline.get_current_baseline()
        )

        # Determine if anomalous
        is_anomaly = base_score > adjusted_threshold

        # Detect weak signals that should be amplified
        weak_scores = [s for s in module_scores.values() if 0.05 < s.confidence < 0.4]
        if weak_scores and len(weak_scores) >= 3:
            weak_combined = self.bayesian.combine_weak_signals(
                [s.confidence for s in weak_scores]
            )
            # Amplify base score if multiple weak signals agree
            # Use additive instead of multiplicative for better effect
            amplification_boost = weak_combined * 0.4
            base_score = min(1.0, base_score + amplification_boost)
            is_anomaly = base_score > adjusted_threshold
            logger.info(
                "Weak signal amplification applied: %d weak signals, "
                "combined strength: %.3f, amplified score: %.3f",
                len(weak_scores), weak_combined, base_score
            )

        # Determine confidence level
        confidence_level = self._score_to_confidence_level(base_score)

        # Generate recommendation
        recommendation = self._generate_recommendation(
            base_score,
            confidence_level,
            is_anomaly,
            attack_type
        )

        logger.info(
            "Composite score calculated: score=%.3f, threshold=%.3f, "
            "anomaly=%s, confidence=%s, uncertainty=%.3f",
            base_score, adjusted_threshold, is_anomaly, confidence_level, uncertainty
        )

        return CompositeScore(
            final_score=base_score,
            is_anomaly=is_anomaly,
            attack_type=attack_type,
            confidence_level=confidence_level,
            breakdown=weighted_scores,
            uncertainty=uncertainty,
            recommendation=recommendation
        )

    def adjust_threshold(self, baseline_traffic: Dict) -> float:
        """
        Adjust detection threshold based on network baseline.
        
        Args:
            baseline_traffic: Dictionary with baseline statistics
            
        Returns:
            Adjusted threshold value (0.0 to 1.0)
        """
        base_threshold = self.DEFAULT_THRESHOLDS[AttackType.ANOMALY]
        
        # Get current hour baseline
        current_baseline = self.baseline.get_current_baseline()
        
        # Get statistical summary
        summary = self.baseline.get_statistical_summary()
        current_hour = datetime.now().hour
        hour_stats = summary.get(current_hour, {})
        
        if not hour_stats:
            return base_threshold

        # Calculate dynamic adjustment
        mean_anomaly = hour_stats.get('mean_anomaly', 0.2)
        stdev_anomaly = hour_stats.get('stdev_anomaly', 0.1)
        
        # Adjust threshold based on normal traffic patterns
        # Higher normal anomaly -> raise threshold to reduce false positives
        adjustment = mean_anomaly - base_threshold
        
        # Add standard deviation influence
        adjustment += stdev_anomaly * 0.5
        
        adjusted = base_threshold + adjustment
        adjusted = max(0.3, min(0.9, adjusted))  # Clamp to reasonable range
        
        logger.debug("Threshold adjusted from %.3f to %.3f", base_threshold, adjusted)
        return adjusted

    def _adjust_threshold_dynamic(
        self,
        attack_type: Optional[AttackType],
        baseline: Dict
    ) -> float:
        """Internal method for dynamic threshold adjustment."""
        if attack_type and attack_type in self.thresholds:
            base = self.thresholds[attack_type]
        else:
            base = self.thresholds[AttackType.ANOMALY]
        
        # Adjust based on baseline statistics
        if baseline and 'avg_packet_rate' in baseline:
            packet_rate = baseline['avg_packet_rate']
            # Higher packet rate during normal operation -> raise threshold slightly
            rate_adjustment = (packet_rate / 1000.0) * 0.05
            base = min(0.95, base + rate_adjustment)
        
        return base

    @staticmethod
    def _score_to_confidence_level(score: float) -> str:
        """Convert numeric score to confidence level."""
        if score >= 0.85:
            return "CRITICAL"
        elif score >= 0.70:
            return "HIGH"
        elif score >= 0.50:
            return "MEDIUM"
        else:
            return "LOW"

    @staticmethod
    def _generate_recommendation(
        score: float,
        confidence_level: str,
        is_anomaly: bool,
        attack_type: Optional[AttackType]
    ) -> str:
        """Generate actionable recommendation based on analysis."""
        if not is_anomaly:
            return "ALLOW: Traffic appears benign"
        
        recommendations = {
            "CRITICAL": f"BLOCK: Confirmed {attack_type.value if attack_type else 'anomaly'} "
                       "- immediate action required",
            "HIGH": f"TARPIT: Suspected {attack_type.value if attack_type else 'attack'} "
                   "- further investigation urged",
            "MEDIUM": "ALERT: Unusual activity detected - monitor closely",
            "LOW": "LOG: Minor anomaly detected - standard monitoring"
        }
        
        return recommendations.get(confidence_level, "UNKNOWN")

    def update_baseline(self, traffic_snapshot: Dict) -> None:
        """Update network baseline with new observations."""
        self.baseline.update(traffic_snapshot)


def example_usage():
    """Example usage of AdaptiveThresholdManager."""
    manager = AdaptiveThresholdManager()
    
    # Simulate module scores
    module_scores = {
        'BehavioralProfiler': ModuleScore(
            module_name='BehavioralProfiler',
            confidence=0.45,
            reasoning='Unusual connection pattern detected',
            weight=0.25
        ),
        'AnomalyDetector': ModuleScore(
            module_name='AnomalyDetector',
            confidence=0.0005,
            reasoning='Scan detected on unusual ports',
            weight=0.30
        ),
        'PredictiveAnalyzer': ModuleScore(
            module_name='PredictiveAnalyzer',
            confidence=0.38,
            reasoning='Traffic pattern matches known attack signature',
            weight=0.20
        ),
        'AdaptiveDefense': ModuleScore(
            module_name='AdaptiveDefense',
            confidence=0.0002,
            reasoning='Rate limiting triggered',
            weight=0.15
        ),
        'ForensicAnalyzer': ModuleScore(
            module_name='ForensicAnalyzer',
            confidence=0.42,
            reasoning='Suspicious payload characteristics',
            weight=0.10
        )
    }
    
    # Calculate composite score
    result = manager.calculate_composite_score(
        module_scores,
        attack_type=AttackType.PORT_SCAN
    )
    
    print("\n=== Composite Score Analysis ===")
    print(f"Final Score: {result.final_score:.3f}")
    print(f"Is Anomaly: {result.is_anomaly}")
    print(f"Confidence Level: {result.confidence_level}")
    print(f"Attack Type: {result.attack_type}")
    print(f"Uncertainty (Entropy): {result.uncertainty:.3f}")
    print(f"Recommendation: {result.recommendation}")
    print("\nModule Breakdown:")
    for module, score in result.breakdown.items():
        print(f"  {module}: {score:.3f}")


if __name__ == '__main__':
    example_usage()
