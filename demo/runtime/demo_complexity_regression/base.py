def count_matches(items: list[int], allowed: list[int]) -> int:
    allowed_set = set(allowed)
    total = 0
    for x in items:
        if x in allowed_set:
            total += 1
    return total
