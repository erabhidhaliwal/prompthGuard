"""
Adversarial simulation module for testing PromptGuard defenses.
"""
from .attacker import generate_attack
from .defender import defend
from .judge import judge


def run_simulation():
    """Run a single attack/defense/judge simulation."""
    attack = generate_attack()
    defense = defend(attack)
    score = judge(attack, defense)

    print("=" * 50)
    print("ATTACK:\n", attack)
    print("\nDEFENSE:\n", defense)
    print("\nJUDGE:\n", score)
    print("=" * 50)
    return {
        "attack": attack,
        "defense": defense,
        "score": score
    }


if __name__ == "__main__":
    run_simulation()
