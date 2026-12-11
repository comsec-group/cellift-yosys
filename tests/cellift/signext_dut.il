# Cells whose taint rule must extend an operand as the cell does, or cut it down to the result width.
module \dut
  wire width 3 input 1 \a
  wire width 3 input 2 \b
  wire width 5 input 3 \c
  wire width 5 output 4 \y_add
  wire width 5 output 5 \y_and
  wire width 5 output 6 \y_or
  wire width 5 output 7 \y_xor
  wire width 5 output 8 \y_xnor
  wire output 9 \y_eq
  wire output 10 \y_ne
  wire width 3 output 11 \y_neg
  wire width 5 output 12 \y_shift
  cell $add \add_cell
    parameter \A_SIGNED 1
    parameter \A_WIDTH 3
    parameter \B_SIGNED 1
    parameter \B_WIDTH 3
    parameter \Y_WIDTH 5
    connect \A \a
    connect \B \b
    connect \Y \y_add
  end
  cell $and \and_cell
    parameter \A_SIGNED 1
    parameter \A_WIDTH 3
    parameter \B_SIGNED 1
    parameter \B_WIDTH 3
    parameter \Y_WIDTH 5
    connect \A \a
    connect \B \b
    connect \Y \y_and
  end
  cell $or \or_cell
    parameter \A_SIGNED 1
    parameter \A_WIDTH 3
    parameter \B_SIGNED 1
    parameter \B_WIDTH 3
    parameter \Y_WIDTH 5
    connect \A \a
    connect \B \b
    connect \Y \y_or
  end
  cell $xor \xor_cell
    parameter \A_SIGNED 1
    parameter \A_WIDTH 3
    parameter \B_SIGNED 1
    parameter \B_WIDTH 3
    parameter \Y_WIDTH 5
    connect \A \a
    connect \B \b
    connect \Y \y_xor
  end
  cell $xnor \xnor_cell
    parameter \A_SIGNED 1
    parameter \A_WIDTH 3
    parameter \B_SIGNED 1
    parameter \B_WIDTH 3
    parameter \Y_WIDTH 5
    connect \A \a
    connect \B \b
    connect \Y \y_xnor
  end
  cell $eq \eq_cell
    parameter \A_SIGNED 1
    parameter \A_WIDTH 3
    parameter \B_SIGNED 1
    parameter \B_WIDTH 5
    parameter \Y_WIDTH 1
    connect \A \a
    connect \B \c
    connect \Y \y_eq
  end
  cell $ne \ne_cell
    parameter \A_SIGNED 1
    parameter \A_WIDTH 3
    parameter \B_SIGNED 1
    parameter \B_WIDTH 5
    parameter \Y_WIDTH 1
    connect \A \a
    connect \B \c
    connect \Y \y_ne
  end
  cell $neg \neg_cell
    parameter \A_SIGNED 0
    parameter \A_WIDTH 5
    parameter \Y_WIDTH 3
    connect \A \c
    connect \Y \y_neg
  end
  cell $shift \shift_cell
    parameter \A_SIGNED 1
    parameter \A_WIDTH 3
    parameter \B_SIGNED 1
    parameter \B_WIDTH 3
    parameter \Y_WIDTH 5
    connect \A \a
    connect \B \b
    connect \Y \y_shift
  end
end
