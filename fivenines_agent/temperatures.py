import psutil
from fivenines_agent.debug import debug

@debug('temperatures')
def temperatures():
  if not hasattr(psutil, "sensors_temperatures"):
    return {}

  return {
    name: [
      sensor._replace(
        high=_threshold(sensor.high), critical=_threshold(sensor.critical)
      )
      for sensor in sensors
    ]
    for name, sensors in psutil.sensors_temperatures().items()
  }


def _threshold(degrees):
  # Of a thermal zone, psutil divides a threshold by 1000 once for each trip
  # point it reads after it: 95 degrees can come as 0.095. Unknown then.
  return None if degrees is not None and 0 < degrees < 1 else degrees
