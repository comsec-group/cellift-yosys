#include "kernel/rtlil.h"
#include "kernel/utils.h"
#include "kernel/log.h"
#include "kernel/yosys.h"

USING_YOSYS_NAMESPACE
extern std::vector<RTLIL::SigSpec> get_corresponding_taint_signals(RTLIL::Module* module, std::vector<string> *excluded_signals, const RTLIL::SigSpec &sig, unsigned int num_taints);

// Routes `sig` by `distance` positions. Bits shifted in are `fill` (right shifts) or 0 (left shifts).
static RTLIL::SigSpec route(const RTLIL::SigSpec &sig, int distance, bool is_right, RTLIL::SigBit fill) {
    int width = sig.size();
    RTLIL::SigSpec ret;
    for (int j = 0; j < width; j++) {
        long src = is_right ? (long)j + distance : (long)j - distance;
        if (src < 0)
            ret.append(RTLIL::State::S0);
        else if (src >= width)
            ret.append(fill);
        else
            ret.append(sig[src]);
    }
    return ret;
}

/**
 * Exact taint logic for $shl, $sshl, $shr and $sshr, as a fold over the barrel-shifter stages.
 *
 * Stage s conditionally routes the word by 2^s. If the amount bit is untainted, the taint follows the
 * selected branch. If it is tainted, an output bit is tainted iff either branch is tainted or the two
 * branch values differ. Each amount bit controls exactly one stage, so the fold is exact.
 * The rule is from celliftpp (choice-network fold) and is checked exhaustively in tests/cellift.
 *
 * @param module the current module instance
 * @param cell the current cell instance
 *
 * @return keep_current_cell
 */
bool cellift_shift_fold(RTLIL::Module *module, RTLIL::Cell *cell, unsigned int num_taints, std::vector<string> *excluded_signals) {

    const unsigned int A = 0, B = 1, Y = 2;
    const unsigned int NUM_PORTS = 3;
    RTLIL::SigSpec ports[NUM_PORTS] = {cell->getPort(ID::A), cell->getPort(ID::B), cell->getPort(ID::Y)};
    std::vector<RTLIL::SigSpec> port_taints[NUM_PORTS];

    for (unsigned int i = 0; i < NUM_PORTS; ++i)
        port_taints[i] = get_corresponding_taint_signals(module, excluded_signals, ports[i], num_taints);

    bool is_right = cell->type.in(ID($shr), ID($sshr));
    bool a_signed = cell->getParam(ID::A_SIGNED).as_bool();
    // Only $sshr fills from the sign bit when shifting right. All four cells sign-extend a signed A to the output width.
    bool sign_fill = cell->type == ID($sshr) && a_signed;
    int a_width = ports[A].size();
    int y_width = ports[Y].size();
    if (y_width == 0)
        return true;

    // Left shifts never bring bits back from above Y, so Y bits suffice. Right shifts need all of A.
    int work_width = is_right ? std::max(a_width, y_width) : y_width;

    auto extend = [&](RTLIL::SigSpec sig) {
        if (sig.size() > work_width)
            return sig.extract(0, work_width);
        sig.extend_u0(work_width, a_signed);
        return sig;
    };

    RTLIL::SigSpec value = extend(ports[A]);
    std::vector<RTLIL::SigSpec> taints;
    for (unsigned int taint_id = 0; taint_id < num_taints; taint_id++)
        taints.push_back(extend(port_taints[A][taint_id]));

    for (int stage = 0; stage < ports[B].size(); stage++) {
        // Beyond the word width, every further stage routes the whole word out.
        int distance = stage < 30 ? std::min(1 << stage, work_width) : work_width;
        RTLIL::SigBit amount_bit = ports[B][stage];

        RTLIL::SigSpec routed_value = route(value, distance, is_right, sign_fill ? value[work_width-1] : RTLIL::State::S0);
        RTLIL::SigSpec branch_diff = module->Xor(NEW_ID, value, routed_value);

        for (unsigned int taint_id = 0; taint_id < num_taints; taint_id++) {
            RTLIL::SigSpec &taint = taints[taint_id];
            RTLIL::SigSpec routed_taint = route(taint, distance, is_right, sign_fill ? taint[work_width-1] : RTLIL::State::S0);

            RTLIL::SigSpec selected_taint = module->Mux(NEW_ID, taint, routed_taint, amount_bit);
            RTLIL::SigSpec any_taint = module->Or(NEW_ID, taint, routed_taint);
            RTLIL::SigSpec hull_taint = module->Or(NEW_ID, any_taint, branch_diff);
            taint = module->Mux(NEW_ID, selected_taint, hull_taint, port_taints[B][taint_id][stage]);
        }
        value = module->Mux(NEW_ID, value, routed_value, amount_bit);
    }

    for (unsigned int taint_id = 0; taint_id < num_taints; taint_id++)
        module->connect(port_taints[Y][taint_id], taints[taint_id].extract(0, y_width));

    return true;
}
