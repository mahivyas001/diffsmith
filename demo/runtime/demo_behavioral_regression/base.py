def apply_discount(price: float, is_vip: bool) -> float:
    if is_vip and price >= 100.0:
        return price * 0.8
    return price


def checkout_total(items: list[float], is_vip: bool) -> float:
    subtotal = sum(items)
    return apply_discount(subtotal, is_vip)
