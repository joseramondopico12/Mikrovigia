(function () {
  'use strict';

  // Tabla ligera de prefijos OUI frecuentes en redes domesticas, oficina y homelab
  const OUI_TABLE = {
    // MikroTik
    '000C42': ['MikroTik', 'router'],
    '085531': ['MikroTik', 'router'],
    '18FD74': ['MikroTik', 'router'],
    '2CC81B': ['MikroTik', 'router'],
    '488F5A': ['MikroTik', 'router'],
    '4C5E0C': ['MikroTik', 'router'],
    '64D154': ['MikroTik', 'router'],
    '6C3B6B': ['MikroTik', 'router'],
    '744D28': ['MikroTik', 'router'],
    'B869F4': ['MikroTik', 'router'],
    'C4AD34': ['MikroTik', 'router'],
    'CC2DE0': ['MikroTik', 'router'],
    'D401C3': ['MikroTik', 'router'],
    'D4CA6D': ['MikroTik', 'router'],
    'DC2C6E': ['MikroTik', 'router'],
    'E48D8C': ['MikroTik', 'router'],
    'F41E57': ['MikroTik', 'router'],

    // Ubiquiti
    '00156D': ['Ubiquiti', 'router'],
    '002722': ['Ubiquiti', 'router'],
    '0418D6': ['Ubiquiti', 'router'],
    '18E829': ['Ubiquiti', 'router'],
    '245A4C': ['Ubiquiti', 'router'],
    '24A43C': ['Ubiquiti', 'router'],
    '44D9E7': ['Ubiquiti', 'router'],
    '68D79A': ['Ubiquiti', 'router'],
    '7483C2': ['Ubiquiti', 'router'],
    '788A20': ['Ubiquiti', 'router'],
    '802AA8': ['Ubiquiti', 'router'],
    'B4FBE4': ['Ubiquiti', 'router'],
    'D021F9': ['Ubiquiti', 'router'],
    'E063DA': ['Ubiquiti', 'router'],
    'F09FC2': ['Ubiquiti', 'router'],
    'FC4DD4': ['Ubiquiti', 'router'],

    // TP-Link
    '14CC20': ['TP-Link', 'router'],
    '18A6F7': ['TP-Link', 'router'],
    '30B5C2': ['TP-Link', 'router'],
    '50C7BF': ['TP-Link', 'router'],
    '54AF97': ['TP-Link', 'router'],
    '60E327': ['TP-Link', 'router'],
    '8416F9': ['TP-Link', 'router'],
    '98DED0': ['TP-Link', 'router'],
    'B09575': ['TP-Link', 'router'],
    'C025E9': ['TP-Link', 'router'],
    'D80D17': ['TP-Link', 'router'],
    'E894F6': ['TP-Link', 'router'],
    'F4F26D': ['TP-Link', 'router'],

    // Netgear & Cisco & Asus
    '00146C': ['Netgear', 'router'],
    '204E7F': ['Netgear', 'router'],
    'A040A0': ['Netgear', 'router'],
    '00000C': ['Cisco', 'router'],
    '001B54': ['Cisco', 'router'],
    '046C59': ['Asus', 'router'],
    '08606E': ['Asus', 'router'],
    '1C872C': ['Asus', 'router'],
    '2CFDA1': ['Asus', 'pc'],
    '38D547': ['Asus', 'router'],
    '50465D': ['Asus', 'pc'],
    'AC9E17': ['Asus', 'router'],

    // Apple
    '001CB3': ['Apple', 'phone'],
    '002500': ['Apple', 'pc'],
    '040CCE': ['Apple', 'pc'],
    '14109F': ['Apple', 'phone'],
    '28CFE9': ['Apple', 'phone'],
    '3C15C2': ['Apple', 'pc'],
    '40A6D9': ['Apple', 'phone'],
    '5855CA': ['Apple', 'phone'],
    '60F81D': ['Apple', 'pc'],
    '705681': ['Apple', 'phone'],
    '8866A5': ['Apple', 'phone'],
    'A483E7': ['Apple', 'pc'],
    'ACBC32': ['Apple', 'pc'],
    'BC52B7': ['Apple', 'phone'],
    'D023DB': ['Apple', 'phone'],
    'F01898': ['Apple', 'pc'],
    'F8FFC2': ['Apple', 'phone'],

    // Samsung
    '001632': ['Samsung', 'phone'],
    '002119': ['Samsung', 'phone'],
    '18227E': ['Samsung', 'phone'],
    '28BAB5': ['Samsung', 'tv'],
    '3423BA': ['Samsung', 'phone'],
    '50A4C8': ['Samsung', 'tv'],
    '64B310': ['Samsung', 'phone'],
    '78471D': ['Samsung', 'tv'],
    '8425DB': ['Samsung', 'phone'],
    'A00B2A': ['Samsung', 'phone'],
    'B407F9': ['Samsung', 'phone'],
    'CC07AB': ['Samsung', 'tv'],
    'E47CF9': ['Samsung', 'phone'],

    // Xiaomi & Huawei
    '04CF8C': ['Xiaomi', 'iot'],
    '286C07': ['Xiaomi', 'iot'],
    '34CE00': ['Xiaomi', 'iot'],
    '508CB1': ['Xiaomi', 'phone'],
    '640980': ['Xiaomi', 'phone'],
    '7811DC': ['Xiaomi', 'iot'],
    '8CF5A3': ['Xiaomi', 'phone'],
    '001E10': ['Huawei', 'phone'],
    '20A680': ['Huawei', 'phone'],
    '4846FB': ['Huawei', 'phone'],
    '70723C': ['Huawei', 'router'],
    '8828B3': ['Huawei', 'phone'],

    // Google & Amazon & Sonos
    '001A11': ['Google', 'iot'],
    '3C5AB4': ['Google', 'iot'],
    '546009': ['Google', 'iot'],
    '94EB2C': ['Google', 'iot'],
    'F4F5D8': ['Google', 'iot'],
    '0C47C9': ['Amazon', 'iot'],
    '18742E': ['Amazon', 'iot'],
    '40B4CD': ['Amazon', 'iot'],
    '6837E9': ['Amazon', 'iot'],
    '74C246': ['Amazon', 'iot'],
    'F0F0A4': ['Amazon', 'iot'],
    '000E58': ['Sonos', 'iot'],
    '5CAAFD': ['Sonos', 'iot'],
    '7828CA': ['Sonos', 'iot'],

    // Espressif / Tuya / Shelly / Sonoff (IoT)
    '18FE34': ['Espressif (IoT)', 'iot'],
    '240AC4': ['Espressif (IoT)', 'iot'],
    '246F28': ['Espressif (IoT)', 'iot'],
    '30AEA4': ['Espressif (IoT)', 'iot'],
    '3C71BF': ['Espressif (IoT)', 'iot'],
    '483FDA': ['Espressif (IoT)', 'iot'],
    '5CCF7F': ['Espressif (IoT)', 'iot'],
    '600194': ['Espressif (IoT)', 'iot'],
    '7C9EBD': ['Espressif (IoT)', 'iot'],
    '840D8E': ['Espressif (IoT)', 'iot'],
    '84CCA8': ['Espressif (IoT)', 'iot'],
    '94B97E': ['Espressif (IoT)', 'iot'],
    'A4CF12': ['Espressif (IoT)', 'iot'],
    'B4E62D': ['Espressif (IoT)', 'iot'],
    'BCFF4D': ['Espressif (IoT)', 'iot'],
    'C44F33': ['Espressif (IoT)', 'iot'],
    'CC50E3': ['Espressif (IoT)', 'iot'],
    'DC4F22': ['Espressif (IoT)', 'iot'],
    'ECFABC': ['Espressif (IoT)', 'iot'],
    'D8F15B': ['Tuya / SmartLife', 'iot'],
    '508A06': ['Tuya / SmartLife', 'iot'],
    'E8DB84': ['Shelly / Tuya', 'iot'],

    // Raspberry Pi
    '28CDC1': ['Raspberry Pi', 'server'],
    'B827EB': ['Raspberry Pi', 'server'],
    'D83ADD': ['Raspberry Pi', 'server'],
    'DC2632': ['Raspberry Pi', 'server'],
    'DCA632': ['Raspberry Pi', 'server'],
    'E45F01': ['Raspberry Pi', 'server'],

    // Synology & QNAP
    '001132': ['Synology NAS', 'server'],
    '9009D0': ['Synology NAS', 'server'],
    '00089B': ['QNAP NAS', 'server'],
    '245EBE': ['QNAP NAS', 'server'],

    // Virtualizacion (VMware / Proxmox / QEMU / Hyper-V / VirtualBox)
    '000C29': ['VMware VM', 'server'],
    '005056': ['VMware VM', 'server'],
    '525400': ['QEMU / Proxmox', 'server'],
    'BC2411': ['Proxmox VE', 'server'],
    '080027': ['VirtualBox', 'server'],
    '00155D': ['Hyper-V', 'server'],

    // Intel / Realtek / Dell / HP / Lenovo
    '001B21': ['Intel', 'pc'],
    '3C970E': ['Lenovo / Intel', 'pc'],
    '482AE3': ['Lenovo', 'pc'],
    '98E7F4': ['HP', 'pc'],
    '001E0B': ['HP', 'server'],
    '001422': ['Dell', 'pc'],
    'D4BED9': ['Dell', 'pc'],
    '00E04C': ['Realtek', 'pc'],
    '107B44': ['Realtek / Asus', 'pc'],

    // LG & Sony & Nintendo & Microsoft Xbox
    '001E75': ['LG Electronics', 'tv'],
    '10683F': ['LG Electronics', 'tv'],
    '388C50': ['LG Electronics', 'tv'],
    '785D78': ['LG Electronics', 'tv'],
    '001D0D': ['Sony / PlayStation', 'console'],
    '280DFC': ['Sony / PlayStation', 'console'],
    '709E29': ['Sony / PlayStation', 'console'],
    'A8E3EE': ['Sony / PlayStation', 'console'],
    '001F32': ['Nintendo', 'console'],
    '58BDA3': ['Nintendo', 'console'],
    '98B6E9': ['Nintendo', 'console'],
    '7C1E52': ['Microsoft Xbox', 'console'],
    'C83F26': ['Microsoft Xbox', 'console'],

    // Camaras IP (Hikvision, Dahua, Reolink)
    '2857BE': ['Hikvision', 'camera'],
    '4419B6': ['Hikvision', 'camera'],
    '54C415': ['Hikvision', 'camera'],
    'C056E3': ['Hikvision', 'camera'],
    '14A78B': ['Dahua', 'camera'],
    '3CEF8C': ['Dahua', 'camera'],
    '9002A9': ['Dahua', 'camera'],
    'EC71DB': ['Reolink', 'camera'],

    // Impresoras (Brother, Epson, Canon)
    '001BA9': ['Brother', 'printer'],
    '30055C': ['Brother', 'printer'],
    '000048': ['Epson', 'printer'],
    '0026AB': ['Epson', 'printer'],
    '64EB8C': ['Epson', 'printer'],
    '001E8F': ['Canon', 'printer'],
    '180C77': ['Canon', 'printer']
  };

  function lookupMacVendor(mac) {
    if (!mac || typeof mac !== 'string') return { vendor: null, suggestedIcon: null };
    const hex = mac.replace(/[^0-9A-Fa-f]/g, '').toUpperCase();
    if (hex.length < 6) return { vendor: null, suggestedIcon: null };
    const prefix = hex.slice(0, 6);
    const entry = OUI_TABLE[prefix];
    if (entry) {
      return { vendor: entry[0], suggestedIcon: entry[1] };
    }
    // Comprobar bit LAA (Locally Administered Address: segundo nibble 2, 6, A, E) -> MAC aleatoria movil
    const secondChar = hex[1];
    if (secondChar === '2' || secondChar === '6' || secondChar === 'A' || secondChar === 'E') {
      return { vendor: 'MAC Privada / Aleatoria', suggestedIcon: 'phone' };
    }
    return { vendor: null, suggestedIcon: null };
  }

  window.lookupMacVendor = lookupMacVendor;
})();
