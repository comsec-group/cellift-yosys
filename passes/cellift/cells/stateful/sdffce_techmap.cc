#include "kernel/rtlil.h"
#include "kernel/utils.h"
#include "kernel/log.h"
#include "kernel/yosys.h"

USING_YOSYS_NAMESPACE
extern std::vector<RTLIL::SigSpec> get_corresponding_taint_signals(RTLIL::Module* module, std::vector<string> *excluded_signals, const RTLIL::SigSpec &sig, unsigned int num_taints);

/**
 * @param module the current module instance
 * @param cell the current cell instance
*
 * @return keep_current_cell
 */
bool cellift_sdffce_techmap(RTLIL::Module *module, RTLIL::Cell *cell, unsigned int num_taints, std::vector<string> *excluded_signals) {

    const unsigned int C = 0, R = 1, E = 2, D = 3, Q = 4;

    const unsigned int NUM_PORTS = 5;
    RTLIL::SigSpec ports[NUM_PORTS] = {cell->getPort(ID::C), cell->getPort(ID::R), cell->getPort(ID::E), cell->getPort(ID::D), cell->getPort(ID::Q)};
    std::vector<RTLIL::SigSpec> port_taints[NUM_PORTS];
    for (unsigned int i = 0; i < NUM_PORTS; ++i) {
        port_taints[i] = get_corresponding_taint_signals(module, excluded_signals, ports[i], num_taints);
    }

    int data_width = ports[D].size();
    bool clk_polarity = cell->type.in(ID($_SDFFCE_PN0N_), ID($_SDFFCE_PN0P_), ID($_SDFFCE_PN1N_), ID($_SDFFCE_PN1P_), ID($_SDFFCE_PP0N_), ID($_SDFFCE_PP0P_), ID($_SDFFCE_PP1N_), ID($_SDFFCE_PP1P_));
    bool rst_lvl      = cell->type.in(ID($_SDFFCE_NP0N_), ID($_SDFFCE_NP0P_), ID($_SDFFCE_NP1N_), ID($_SDFFCE_NP1P_), ID($_SDFFCE_PP0N_), ID($_SDFFCE_PP0P_), ID($_SDFFCE_PP1N_), ID($_SDFFCE_PP1P_));
    bool en_polarity  = cell->type.in(ID($_SDFFCE_NN0P_), ID($_SDFFCE_NN1P_), ID($_SDFFCE_NP0P_), ID($_SDFFCE_NP1P_), ID($_SDFFCE_PN0P_), ID($_SDFFCE_PN1P_), ID($_SDFFCE_PP0P_), ID($_SDFFCE_PP1P_));
    bool rst_val      = cell->type.in(ID($_SDFFCE_NN1N_), ID($_SDFFCE_NN1P_), ID($_SDFFCE_NP1N_), ID($_SDFFCE_NP1P_), ID($_SDFFCE_PN1N_), ID($_SDFFCE_PN1P_), ID($_SDFFCE_PP1N_), ID($_SDFFCE_PP1P_));
    RTLIL::SigSpec rst_value(rst_val ? RTLIL::State::S1 : RTLIL::State::S0, data_width);

    RTLIL::SigBit en_bit = ports[E][0];
    RTLIL::SigBit not_en_bit = module->Not(NEW_ID, ports[E]);

    RTLIL::SigSpec en_spec;
    RTLIL::SigSpec not_en_spec;
    // Invert the enable signal if useful.
    if (en_polarity) {
        en_spec = RTLIL::SigSpec(en_bit, data_width);
        not_en_spec = RTLIL::SigSpec(not_en_bit, data_width);
    } else {
        not_en_spec = RTLIL::SigSpec(en_bit, data_width);
        en_spec = RTLIL::SigSpec(not_en_bit, data_width);
    }

    // The reset only applies to an enabled flip-flop: the cell is a $dffe whose data input is (reset ? reset value : D).
    // The taint flip-flop therefore cannot use a reset of its own, which would clear the taint of a disabled flip-flop.
    RTLIL::SigSpec d_or_rst = rst_lvl ? module->Mux(NEW_ID, ports[D], rst_value, ports[R]) : module->Mux(NEW_ID, rst_value, ports[D], ports[R]);
    RTLIL::SigSpec d_xor_q = module->Xor(NEW_ID, d_or_rst, ports[Q]);
    for (unsigned int taint_id = 0; taint_id < num_taints; taint_id++) {
        // The reset value is untainted.
        RTLIL::SigSpec no_taint(RTLIL::State::S0, data_width);
        RTLIL::SigSpec d_or_rst_taint = rst_lvl ? module->Mux(NEW_ID, port_taints[D][taint_id], no_taint, ports[R]) : module->Mux(NEW_ID, no_taint, port_taints[D][taint_id], ports[R]);
        RTLIL::SigSpec d_taint_or_q_taint = module->Or(NEW_ID, d_or_rst_taint, port_taints[Q][taint_id]);
        RTLIL::SigSpec d_q_tainted_or_distinct = module->Or(NEW_ID, d_xor_q, d_taint_or_q_taint);

        RTLIL::SigSpec en_spec_taint;
        en_spec_taint = RTLIL::SigSpec(port_taints[E][taint_id], data_width);

        // Intermediate signals to OR together.
        RTLIL::SigSpec reduce_or_arr[3];
        reduce_or_arr[0] = module->And(NEW_ID, en_spec, d_or_rst_taint);
        reduce_or_arr[1] = module->And(NEW_ID, not_en_spec, port_taints[Q][taint_id]);
        reduce_or_arr[2] = module->And(NEW_ID, d_q_tainted_or_distinct, en_spec_taint);

        RTLIL::SigSpec reduce_or_interm = module->Or(NEW_ID, reduce_or_arr[0], reduce_or_arr[1]);
        RTLIL::SigSpec reduce_or_output = module->Or(NEW_ID, reduce_or_interm, reduce_or_arr[2]);

        RTLIL::Cell *new_ff = module->addDff(NEW_ID, ports[C], reduce_or_output, port_taints[Q][taint_id], clk_polarity);
        new_ff->set_bool_attribute(ID(taint_ff));
    }

    return true;
}
