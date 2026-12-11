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
bool cellift_dlatch(RTLIL::Module *module, RTLIL::Cell *cell, unsigned int num_taints, std::vector<string> *excluded_signals) {

    const unsigned int EN = 0, D = 1, Q = 2;
    const unsigned int NUM_PORTS = 3;
    RTLIL::SigSpec ports[NUM_PORTS] = {cell->getPort(ID::EN), cell->getPort(ID::D), cell->getPort(ID::Q)};
    std::vector<RTLIL::SigSpec> port_taints[NUM_PORTS];
    for (unsigned int i = 0; i < NUM_PORTS; ++i)
        port_taints[i] = get_corresponding_taint_signals(module, excluded_signals, ports[i], num_taints);

    bool en_polarity = cell->getParam(ID(EN_POLARITY)).as_bool();

    for (unsigned int taint_id = 0; taint_id < num_taints; taint_id++) {
        RTLIL::Cell *new_latch;
        if (port_taints[EN][taint_id].is_fully_zero())
            new_latch = module->addDlatch(NEW_ID, ports[EN], port_taints[D][taint_id], port_taints[Q][taint_id], en_polarity);
        else {
            // A tainted enable taints the whole latch content. The rule does not compare D with Q, because a transparent latch has already lost its previous content.
            // The taint latch is transparent whenever the latch is transparent or its enable is tainted.
            RTLIL::SigSpec en_active = en_polarity ? ports[EN] : module->Not(NEW_ID, ports[EN]);
            RTLIL::SigSpec taint_latch_en = module->Or(NEW_ID, en_active, port_taints[EN][taint_id]);
            RTLIL::SigSpec taint_latch_d = module->Or(NEW_ID, port_taints[D][taint_id], RTLIL::SigSpec(port_taints[EN][taint_id][0], ports[D].size()));
            new_latch = module->addDlatch(NEW_ID, taint_latch_en, taint_latch_d, port_taints[Q][taint_id], true);
        }
        new_latch->set_bool_attribute(ID(taint_latch));
    }

    return true;
}
