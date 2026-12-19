#!/usr/bin/python3 -I
"""Descripteur OVF de l'appliance AKRONYM commune (ACM ou ARP), pour vSphere (ESXi 7.0 et ultérieur, vmx-17).

    python3 -I appliance/ovf.py SORTIE.ovf VERSION ARP_OVF.py ACM_OVF.py systeme.vmdk:40 sauvegardes.vmdk:20

Matériel : 2 vCPU, 4 Go, UEFI, contrôleur PVSCSI, VMXNET3, deux disques (système, sauvegardes du produit choisi).
Propriétés : produit à installer (vm.role), réseau commun (vm.*), puis celles de chaque produit, lues dans son
propre appliance/ovf.py à l'étiquette embarquée (arp.*, acm.*) sans leurs champs réseau. Aucun secret.
"""
import runpy
import sys
from pathlib import Path
from xml.sax.saxutils import quoteattr

COMMON = ('hostname', 'ip', 'gateway', 'dns_servers', 'dns_search', 'ntp')
NETWORK = (
    ('vm.role', 'Produit', 'Produit à installer', 'ARP (reverse proxy, exposé) ou ACM (certificats, interne). '
     'Un seul produit par VM ; « à choisir à la console » : question au premier démarrage.',
     ('à choisir à la console', 'ARP', 'ACM')),
    ('vm.catalogue', 'Produit', 'Catalogue', 'Automatique : socle et produits GitHub si les signataires sont configurés. Hors ligne : kits embarqués seulement.',
     ('Automatique', 'Hors ligne')),
    ('vm.hostname', 'Réseau', 'Nom d’hôte', 'Nom court de la VM, par exemple reverse01 ou acm-01.', None),
    ('vm.ip', 'Réseau', 'Adresse IPv4 (CIDR)', 'Adresse fixe privée et masque, par exemple 10.0.0.11/24.', None),
    ('vm.gateway', 'Réseau', 'Passerelle', 'Passerelle IPv4 du réseau de la VM.', None),
    ('vm.dns_servers', 'Réseau', 'Serveurs DNS', 'Adresses IPv4 séparées par des espaces.', None),
    ('vm.dns_search', 'Réseau', 'Domaine de recherche', 'Facultatif.', None),
    ('vm.ntp', 'Réseau', 'Serveurs NTP', 'Facultatif, séparés par des espaces (NTP interne conseillé sans Internet).',
     None),
)


def merged(arp_ovf, acm_ovf):
    """Propriétés de l'OVA commune : produit, réseau, puis ARP et ACM sans leurs champs réseau."""
    props = list(NETWORK)
    for path, name in ((arp_ovf, 'ARP'), (acm_ovf, 'ACM')):
        for key, group, label, description, choices in runpy.run_path(str(path))['PROPERTIES']:
            if key.split('.', 1)[1] in COMMON:
                continue
            props.append((key, f'{name} — {group}' if group != name else f'{name} (si produit = {name})',
                          label, description, choices))
    return props


def attr(value):
    return quoteattr(value).encode('ascii', 'xmlcharrefreplace').decode()


def properties(props):
    lines, category = [], None
    for key, group, label, description, choices in props:
        if group != category:
            lines.append(f'      <Category>{attr(group)[1:-1]}</Category>')
            category = group
        qualifiers = f' ovf:qualifiers={attr("ValueMap{" + ",".join(chr(34) + c + chr(34) for c in choices) + "}")}' \
            if choices else ''
        default = choices[0] if choices else ''
        lines.append(f'      <Property ovf:key={attr(key)} ovf:type="string" ovf:userConfigurable="true" '
                     f'ovf:value={attr(default)}{qualifiers}>\n'
                     f'        <Label>{attr(label)[1:-1]}</Label>\n'
                     f'        <Description>{attr(description)[1:-1]}</Description>\n'
                     f'      </Property>')
    return '\n'.join(lines)


def descriptor(version, disks, props):
    """disks : liste de (nom de fichier, taille du fichier en octets, capacité en Gio)."""
    files = '\n'.join(f'    <File ovf:href={attr(name)} ovf:id="file{index}" ovf:size="{size}"/>'
                      for index, (name, size, _) in enumerate(disks, 1))
    disk_section = '\n'.join(
        f'    <Disk ovf:capacity="{capacity}" ovf:capacityAllocationUnits="byte * 2^30" ovf:diskId="vmdisk{index}" '
        f'ovf:fileRef="file{index}" '
        'ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized"/>'
        for index, (_, _, capacity) in enumerate(disks, 1))
    disk_items = '\n'.join(f'''      <Item>
        <rasd:AddressOnParent>{index - 1}</rasd:AddressOnParent>
        <rasd:ElementName>Disque {index}</rasd:ElementName>
        <rasd:HostResource>ovf:/disk/vmdisk{index}</rasd:HostResource>
        <rasd:InstanceID>{10 + index}</rasd:InstanceID>
        <rasd:Parent>3</rasd:Parent>
        <rasd:ResourceType>17</rasd:ResourceType>
      </Item>''' for index in range(1, len(disks) + 1))
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<!-- Appliance AKRONYM (ACM ou ARP) {version} - Rocky Linux 10.3 (BASE_VM_ADMIN appliance/ovf.py) -->
<Envelope vmw:buildId="akronym-{version}" xmlns="http://schemas.dmtf.org/ovf/envelope/1"
    xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1"
    xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData"
    xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData"
    xmlns:vmw="http://www.vmware.com/schema/ovf"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <References>
{files}
  </References>
  <DiskSection>
    <Info>Disques virtuels</Info>
{disk_section}
  </DiskSection>
  <NetworkSection>
    <Info>Réseaux</Info>
    <Network ovf:name="VM Network">
      <Description>Réseau de la VM (ARP : même segment que l’autre nœud et la VIP)</Description>
    </Network>
  </NetworkSection>
  <VirtualSystem ovf:id="akronym-appliance">
    <Info>Appliance AKRONYM (ACM ou ARP)</Info>
    <Name>akronym-appliance-{version}</Name>
    <ProductSection ovf:required="false">
      <Info>Paramètres du premier démarrage</Info>
      <Product>Appliance AKRONYM (ACM ou ARP)</Product>
      <Vendor>AKRONYM</Vendor>
      <Version>{version}</Version>
      <FullVersion>{version}</FullVersion>
{properties(props)}
    </ProductSection>
    <AnnotationSection ovf:required="false">
      <Info>Description</Info>
      <Annotation>Appliance AKRONYM {version}. Choisir le produit (ARP ou ACM) ou choisir à la console dans « Produit à installer » : un seul produit par VM. Au premier démarrage, la console prépare la VM puis affiche l’adresse et le code de l’assistant web du produit, qui l’installe sans accès Internet. ARP : déployer deux VM (nœud 1 et nœud 2).</Annotation>
    </AnnotationSection>
    <OperatingSystemSection ovf:id="80" vmw:osType="rhel9_64Guest">
      <Info>Rocky Linux 10.3 (64 bits)</Info>
    </OperatingSystemSection>
    <VirtualHardwareSection ovf:transport="com.vmware.guestInfo">
      <Info>Matériel virtuel</Info>
      <System>
        <vssd:ElementName>Virtual Hardware Family</vssd:ElementName>
        <vssd:InstanceID>0</vssd:InstanceID>
        <vssd:VirtualSystemIdentifier>akronym-appliance</vssd:VirtualSystemIdentifier>
        <vssd:VirtualSystemType>vmx-17</vssd:VirtualSystemType>
      </System>
      <Item>
        <rasd:AllocationUnits>hertz * 10^6</rasd:AllocationUnits>
        <rasd:ElementName>2 processeurs virtuels</rasd:ElementName>
        <rasd:InstanceID>1</rasd:InstanceID>
        <rasd:ResourceType>3</rasd:ResourceType>
        <rasd:VirtualQuantity>2</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits>
        <rasd:ElementName>4096 Mo de mémoire</rasd:ElementName>
        <rasd:InstanceID>2</rasd:InstanceID>
        <rasd:ResourceType>4</rasd:ResourceType>
        <rasd:VirtualQuantity>4096</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:Address>0</rasd:Address>
        <rasd:ElementName>Contrôleur SCSI 0</rasd:ElementName>
        <rasd:InstanceID>3</rasd:InstanceID>
        <rasd:ResourceSubType>VirtualSCSI</rasd:ResourceSubType>
        <rasd:ResourceType>6</rasd:ResourceType>
      </Item>
{disk_items}
      <Item>
        <rasd:AddressOnParent>7</rasd:AddressOnParent>
        <rasd:AutomaticAllocation>true</rasd:AutomaticAllocation>
        <rasd:Connection>VM Network</rasd:Connection>
        <rasd:ElementName>Carte réseau 1</rasd:ElementName>
        <rasd:InstanceID>20</rasd:InstanceID>
        <rasd:ResourceSubType>VmxNet3</rasd:ResourceSubType>
        <rasd:ResourceType>10</rasd:ResourceType>
      </Item>
      <vmw:Config ovf:required="false" vmw:key="firmware" vmw:value="efi"/>
      <vmw:Config ovf:required="false" vmw:key="tools.syncTimeWithHost" vmw:value="false"/>
      <vmw:Config ovf:required="false" vmw:key="powerOpInfo.powerOffType" vmw:value="soft"/>
      <vmw:Config ovf:required="false" vmw:key="powerOpInfo.resetType" vmw:value="soft"/>
      <vmw:ExtraConfig ovf:required="false" vmw:key="disk.EnableUUID" vmw:value="TRUE"/>
    </VirtualHardwareSection>
  </VirtualSystem>
</Envelope>
'''


def main(argv):
    if len(argv) < 6:
        sys.exit(__doc__)
    output, version, arp_ovf, acm_ovf = Path(argv[1]), argv[2], Path(argv[3]), Path(argv[4])
    disks = []
    for item in argv[5:]:
        name, _, capacity = item.rpartition(':')
        path = output.parent / name
        disks.append((path.name, path.stat().st_size, int(capacity)))
    output.write_text(descriptor(version, disks, merged(arp_ovf, acm_ovf)), encoding='utf-8')


if __name__ == '__main__':
    main(sys.argv)
