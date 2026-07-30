import pytest

from knitweb.rts.state import GameState, Order, Unit


def _skirmish() -> GameState:
    units = {
        "red-1": Unit(unit_id="red-1", faction="red", hp=10, max_hp=10, position=(0, 0), attack=3),
        "blue-1": Unit(unit_id="blue-1", faction="blue", hp=10, max_hp=10, position=(0, 3), attack=3),
    }
    return GameState(tick=0, units=units)


def test_move_order_walks_the_path_one_cell_per_tick():
    state = _skirmish()
    path = ((0, 1), (0, 2), (0, 3))
    state = state.step([Order(tick=0, unit_id="red-1", kind="move", path=path)])
    assert state.units["red-1"].position == (0, 1)
    assert state.tick == 1
    state = state.step([])
    assert state.units["red-1"].position == (0, 2)
    state = state.step([])
    assert state.units["red-1"].position == (0, 3)


def test_attack_order_deals_damage_when_adjacent_and_kills_eventually():
    state = _skirmish()
    # Bring red-1 adjacent to blue-1 first.
    state = state.step([Order(tick=0, unit_id="red-1", kind="move", path=((0, 1), (0, 2)))])
    state = state.step([])
    assert state.units["red-1"].position == (0, 2)
    state = state.step([Order(tick=state.tick, unit_id="red-1", kind="attack", target_unit="blue-1")])
    assert state.units["blue-1"].hp == 7
    for _ in range(3):  # 7 -> 4 -> 1 -> 0 (clamped), three more attack ticks
        state = state.step([])
    assert "blue-1" not in state.units  # dead (hp reached 0) and removed


def test_stop_order_clears_path_and_target():
    state = _skirmish()
    state = state.step([Order(tick=0, unit_id="red-1", kind="move", path=((0, 1), (0, 2)))])
    state = state.step([Order(tick=state.tick, unit_id="red-1", kind="stop")])
    assert state.units["red-1"].path == ()
    for _ in range(3):
        state = state.step([])
    assert state.units["red-1"].position == (0, 1)  # never reached (0, 2)


def test_order_for_wrong_tick_is_rejected():
    state = _skirmish()
    with pytest.raises(ValueError, match="applied at tick"):
        state.step([Order(tick=1, unit_id="red-1", kind="move", path=((0, 1),))])


def test_determinism_is_independent_of_order_delivery_sequence():
    """The property knitweb.rts.wire_sync's lockstep networking depends on:
    the SAME set of orders, delivered in ANY order over the network, must
    produce a byte-identical resulting state."""
    state = _skirmish()
    orders = [
        Order(tick=0, unit_id="blue-1", kind="move", path=((0, 2),)),
        Order(tick=0, unit_id="red-1", kind="move", path=((0, 1),)),
    ]
    forward = state.step(orders)
    reversed_delivery = state.step(list(reversed(orders)))
    assert forward.content_hash() == reversed_delivery.content_hash()


def test_content_hash_changes_when_state_diverges():
    state = _skirmish()
    a = state.step([Order(tick=0, unit_id="red-1", kind="move", path=((0, 1),))])
    b = state.step([Order(tick=0, unit_id="red-1", kind="move", path=((1, 0),))])
    assert a.content_hash() != b.content_hash()


def test_orders_for_an_already_dead_unit_are_ignored_and_it_is_dropped():
    units = {
        "red-1": Unit(unit_id="red-1", faction="red", hp=0, max_hp=10, position=(0, 0)),
        "blue-1": Unit(unit_id="blue-1", faction="blue", hp=10, max_hp=10, position=(5, 5)),
    }
    state = GameState(tick=0, units=units)
    state = state.step([Order(tick=0, unit_id="red-1", kind="move", path=((0, 1),))])
    assert "red-1" not in state.units  # dead on entry: order ignored, unit dropped
    assert state.units["blue-1"].position == (5, 5)


def test_orders_for_an_unknown_unit_id_are_silently_ignored():
    state = _skirmish()
    state.step([Order(tick=0, unit_id="does-not-exist", kind="move", path=((0, 1),))])
