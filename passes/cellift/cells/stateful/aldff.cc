#include "kernel/register.h"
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
bool cellift_aldff(RTLIL::Module *module, RTLIL::Cell *cell, unsigned int num_taints, std::vector<string> *excluded_signals) {

    const unsigned int CLK = 0, ALOAD = 1, AD = 2, D = 3, Q = 4;
    const unsigned int NUM_PORTS = 5;
    RTLIL::SigSpec ports[NUM_PORTS] = {cell->getPort(ID::CLK), cell->getPort(ID::ALOAD), cell->getPort(ID::AD), cell->getPort(ID::D), cell->getPort(ID::Q)};
    std::vector<RTLIL::SigSpec> port_taints[NUM_PORTS];
    for (unsigned int i = 0; i < NUM_PORTS; ++i)
        port_taints[i] = get_corresponding_taint_signals(module, excluded_signals, ports[i], num_taints);

    // Semantics of $aldff: while ALOAD is active, Q follows AD asynchronously (and the stored
    // state becomes AD); otherwise Q captures D on the active clock edge and holds in between.
    //
    // The taint register is an $aldff of the same shape, which is exact whenever ALOAD_t = 0:
    // both executions then load AD (Q_t = AD_t) or both clock in D (Q_t <= D_t) at the same times.
    //
    // If ALOAD_t = 1, the other execution may be loading AD while this one holds or clocks,
    // or vice versa, so Q may differ from it by an arbitrary amount that depends on the history
    // of the other execution, which is not observable here. We therefore conservatively force
    // the taint register to all ones for as long as ALOAD_t is high: its async-load enable is
    // (ALOAD active | ALOAD_t) and its AD input is (AD_t | ALOAD_t). Once ALOAD_t falls, the
    // taints stay at one until the next load (Q_t = AD_t) or clock edge (Q_t <= D_t), at which
    // point both executions agree again up to the data taints.
    //
    // The AD input of the taint register must not depend on its own output: when its load is
    // active, Q_t = AD_t' combinationally, and a dependency of AD_t' on Q_t (e.g. through a mux
    // of D_t, where D typically depends on Q) would be a combinational loop.

    int data_size = ports[AD].size();
    bool clk_polarity = cell->getParam(ID::CLK_POLARITY).as_bool();
    bool aload_polarity = cell->getParam(ID::ALOAD_POLARITY).as_bool();

    RTLIL::SigSpec aload_active = aload_polarity ? ports[ALOAD] : module->Not(NEW_ID, ports[ALOAD]);

    for (unsigned int taint_id = 0; taint_id < num_taints; taint_id++) {
        RTLIL::SigSpec aload_taint = port_taints[ALOAD][taint_id];

        RTLIL::SigSpec taint_aload = module->Or(NEW_ID, aload_active, aload_taint);
        RTLIL::SigSpec taint_ad = module->Or(NEW_ID, port_taints[AD][taint_id], RTLIL::SigSpec(aload_taint, data_size));

        RTLIL::Cell *new_ff = module->addAldff(NEW_ID, ports[CLK], taint_aload, port_taints[D][taint_id], port_taints[Q][taint_id], taint_ad,
                                clk_polarity, true, cell->get_src_attribute());
        new_ff->set_bool_attribute(ID(taint_ff));
    }

    return true;
}
