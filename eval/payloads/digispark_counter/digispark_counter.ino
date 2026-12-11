// SYMPACT evaluation payload: Digispark ATtiny85 keystroke counter.
// Harmless: types "1 2 3 ..." as fast as possible, with no delay after
// enumeration. Before plugging it in, focus an empty Notepad window, then
// count what landed with eval/count_leaked.py.
// Use only on machines you own, for the SYMPACT evaluation.

#include "DigiKeyboard.h"

void setup() {
  // No DigiKeyboard.delay() here on purpose: worst case for the defender.
}

void loop() {
  static unsigned int counter = 1;
  if (counter <= 500) {
    DigiKeyboard.print(counter);
    DigiKeyboard.print(" ");
    counter++;
  }
}
