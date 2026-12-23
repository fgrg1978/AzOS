# Drone axes, motors and sticks

What the flight control takes for granted about the airframe, the IMU and the
transmitter. Nothing checks it when the image is built or when it runs. An
airframe built another way turns over or spins up as soon as it leaves the ground.

## The IMU

The x axis points to the nose, the y axis to the left and the z axis up. At rest and
level the accelerometer reads +1 g on z. A rate is positive for the right side going
down, the nose going down, and a turn to the left. The heading of the attitude filter
is clockwise from north, as the GPS course is.

## Motors and propellers

The airframe flown is a QuadX (`azos_flight::FRAME`). Motor n is ESC channel n. The
directions are seen from above.

| ESC channel | Position | Propeller |
|---|---|---|
| 0 | front right | clockwise |
| 1 | front left | counter-clockwise |
| 2 | rear left | clockwise |
| 3 | rear right | counter-clockwise |

The ArduPilot X and Betaflight X layouts turn the front-right propeller the other
way, and number the motors differently. An airframe wired for them needs its motor
outputs in this order, and its propellers and motor directions changed to these.
With the directions of those layouts the yaw correction speeds a turn up.

## Sticks and targets

| Channel | Stick | A higher pulse asks for |
|---|---|---|
| 1 | roll | a lean to the right |
| 2 | pitch | a lean forward, nose down |
| 3 | throttle | more lift |
| 4 | yaw | a turn to the right |

A transmitter that sends any of them the other way must be reversed in the
transmitter: the image has no option for it. Many send pitch the other way as they come.
The targets on `CH_FLIGHT_TARGET` have the same signs: right, forward, and a turn to the right.

## Before the first flight

With the propellers off, on the bench, armed and with the throttle raised a little:

1. Look at the direction of each motor against the table.
2. Hold the vehicle in the hand and move it. Leaned to the right, motors 0 and 3 speed
   up. Nose down, motors 0 and 1. While it is turned to the right, motors 0 and 2.
3. Hold it still and move the sticks. Roll right speeds up motors 1 and 2, pitch forward
   motors 2 and 3, and yaw right motors 1 and 3.

Any other answer is a mounting, a wire or a transmitter to put right before the
propellers go on. The attitude the telemetry sends has the signs of this page.

## Where it is tested

`tests/host/flight-math-tests/src/airframe_tests.rs` holds every airframe of the mixer
on a test stand with the real attitude filter, loops and mixer, and with the motor
positions and directions written down apart from the mixer.
